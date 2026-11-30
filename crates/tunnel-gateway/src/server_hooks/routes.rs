//! 映射生命周期、业务入口准入及受限的公网 HTTP 注解。

use super::{
    AccessRejection, Chain, HookChain, HookFailure, HookHeaders, ServerHooks,
    changes::{HookChanges, Rewrite},
    exchange,
};
use anyhow::Result;
use hyper::body::Bytes;
use serde::Serialize;
use std::net::IpAddr;
use tokio::time::timeout;
use tunnel_session::State;
use uuid::Uuid;

#[derive(Clone, Default)]
pub(super) struct RouteHooks {
    register: HookChain,
    pub(super) close: HookChain,
    access: HookChain,
}

#[derive(Clone, Copy)]
enum Event {
    Register,
    Access,
}

impl Event {
    fn name(self) -> &'static str {
        match self {
            Self::Register => "new_proxy",
            Self::Access => "new_user_connection",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Register => "/api/v1/hooks/new-proxy",
            Self::Access => "/api/v1/hooks/new-user-connection",
        }
    }

    fn audit_action(self) -> &'static str {
        match self {
            Self::Register => "new_proxy_hook",
            Self::Access => "new_user_connection_hook",
        }
    }
}

/// 路由及提供端来自已有的租户授权快照，扩展请求不包含目标凭据。
#[derive(Clone, Copy, Serialize)]
pub struct HookRoute<'a> {
    pub path: &'a str,
    pub kind: &'a str,
    pub provider: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<&'a str>,
}

impl<'a> HookRoute<'a> {
    /// 从已授权的公网路由构建钩子字段。
    pub fn public(route: &'a tunnel_storage::PublicRouteConfig) -> Self {
        let kind = match route.kind {
            tunnel_storage::PublicKind::Http => "http",
            tunnel_storage::PublicKind::Https => "https",
            tunnel_storage::PublicKind::Tcpmux => "tcpmux",
        };
        Self {
            path: &route.path,
            kind,
            provider: &route.provider,
            host: Some(&route.host),
        }
    }
}

#[derive(Serialize)]
struct Payload<'a> {
    version: u8,
    event: &'static str,
    request_id: Uuid,
    owner: &'a str,
    route: HookRoute<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[serde(skip_serializing_if = "HookHeaders::is_empty")]
    headers: HookHeaders,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_id: Option<&'a str>,
}

impl ServerHooks {
    /// 配置了逐连接准入链的网关仍为每条业务连接单独协商。
    pub(crate) fn per_stream_admission(&self) -> bool {
        self.routes.access.0.is_some()
    }

    /// 安装映射注册、关闭与访问准入的独立链。
    pub fn with_routes(mut self, register: HookChain, close: HookChain, access: HookChain) -> Self {
        self.routes = RouteHooks {
            register,
            close,
            access,
        };
        self
    }

    /// 没有注册链时管理事务不必额外读取候选配置。
    pub fn register_mapping_enabled(&self) -> bool {
        self.routes.register.0.is_some()
    }

    /// 进入资源写入前执行。钩子可以返回新的展示名称。
    pub async fn register_mapping(
        &self,
        state: &State,
        owner: &str,
        route: HookRoute<'_>,
        label: &str,
    ) -> Result<Option<String>> {
        let Some(chain) = self.routes.register.0.as_deref() else {
            return Ok(None);
        };
        let mut message = payload(Event::Register, owner, route);
        message.label = Some(label.to_owned());
        let changes = decide(state, chain, Event::Register, message, Rewrite::Label).await?;
        Ok(changes.label.filter(|value| value != label))
    }

    /// 公网 HTTP 注册允许持久化受限的请求与响应注解。
    pub async fn register_public_mapping(
        &self,
        state: &State,
        owner: &str,
        config: &mut tunnel_storage::PublicRouteConfig,
    ) -> Result<()> {
        let Some(chain) = self.routes.register.0.as_deref() else {
            return Ok(());
        };
        let mut message = payload(Event::Register, owner, HookRoute::public(config));
        message.label = Some(config.label.clone());
        let rewrite = if config.kind == tunnel_storage::PublicKind::Http {
            Rewrite::HttpRegistration
        } else {
            Rewrite::Label
        };
        let changes = decide(state, chain, Event::Register, message, rewrite).await?;
        let mut candidate = config.clone();
        if let Some(label) = changes.label {
            candidate.label = label;
        }
        candidate.request_headers.extend(changes.headers.request);
        candidate.response_headers.extend(changes.headers.response);
        if candidate.normalize().is_err() {
            state.history.operation(
                owner,
                &config.path,
                Event::Register.audit_action(),
                HookFailure::InvalidResponse.reason(),
            );
            anyhow::bail!("映射注册改写结果超出配置约束");
        }
        *config = candidate;
        Ok(())
    }

    /// 在已有授权通过后确认本次业务接入。
    pub(crate) async fn admit_user(
        &self,
        state: &State,
        owner: &str,
        route: HookRoute<'_>,
        source: IpAddr,
        device: Option<&str>,
    ) -> Result<()> {
        if let Some(chain) = self.routes.access.0.as_deref() {
            let mut message = payload(Event::Access, owner, route);
            message.source_ip = Some(source);
            message.device_id = device;
            decide(state, chain, Event::Access, message, Rewrite::None).await?;
        }
        Ok(())
    }

    /// 授权并返回此 HTTP 请求专用的改写内容。
    pub(crate) async fn admit_public(
        &self,
        state: &State,
        owner: &str,
        config: &tunnel_storage::PublicRouteConfig,
        source: IpAddr,
    ) -> Result<HookHeaders> {
        let Some(chain) = self.routes.access.0.as_deref() else {
            return Ok(HookHeaders::default());
        };
        let mut message = payload(Event::Access, owner, HookRoute::public(config));
        message.source_ip = Some(source);
        let rewrite = if config.kind == tunnel_storage::PublicKind::Http {
            Rewrite::HttpAccess
        } else {
            Rewrite::None
        };
        Ok(decide(state, chain, Event::Access, message, rewrite)
            .await?
            .headers)
    }
}

impl<'a> From<&'a tunnel_storage::Mapping> for HookRoute<'a> {
    fn from(mapping: &'a tunnel_storage::Mapping) -> Self {
        Self {
            path: &mapping.path,
            kind: &mapping.kind,
            provider: &mapping.provider,
            host: None,
        }
    }
}

fn payload<'a>(event: Event, owner: &'a str, route: HookRoute<'a>) -> Payload<'a> {
    Payload {
        version: 1,
        event: event.name(),
        request_id: Uuid::new_v4(),
        owner,
        route,
        label: None,
        headers: HookHeaders::default(),
        source_ip: None,
        device_id: None,
    }
}

async fn decide(
    state: &State,
    chain: &Chain,
    event: Event,
    message: Payload<'_>,
    rewrite: Rewrite,
) -> Result<HookChanges> {
    let owner = message.owner;
    let path = message.route.path;
    match run_chain(chain, event, message, rewrite).await {
        Ok(changes) => Ok(changes),
        Err(failure) => {
            state
                .history
                .operation(owner, path, event.audit_action(), failure.reason());
            match event {
                Event::Register => anyhow::bail!("映射未通过注册策略"),
                Event::Access => Err(AccessRejection(failure).into()),
            }
        }
    }
}

async fn run_chain(
    chain: &Chain,
    event: Event,
    mut message: Payload<'_>,
    rewrite: Rewrite,
) -> Result<HookChanges, HookFailure> {
    let _slot = chain.slots.try_acquire().map_err(|_| HookFailure::Busy)?;
    timeout(chain.deadline, async {
        for &endpoint in &chain.endpoints {
            let raw = serde_json::to_vec(&message).map_err(|_| HookFailure::Unavailable)?;
            let changes = exchange(endpoint, event.path(), Bytes::from(raw), rewrite).await?;
            if changes.label.is_some() {
                message.label = changes.label;
            }
            message.headers.extend(changes.headers)?;
        }
        Ok(HookChanges {
            label: message.label,
            headers: message.headers,
        })
    })
    .await
    .map_err(|_| HookFailure::Timeout)?
}

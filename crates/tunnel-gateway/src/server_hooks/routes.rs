//! 映射生命周期事件及业务入口准入。扩展只能拒绝访问或调整映射的展示名称。

use super::{Chain, HookChain, HookFailure, ServerHooks, exchange};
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
    close: HookChain,
    access: HookChain,
}

#[derive(Clone, Copy)]
enum Event {
    Register,
    Close,
    Access,
}

impl Event {
    fn name(self) -> &'static str {
        match self {
            Self::Register => "new_proxy",
            Self::Close => "close_proxy",
            Self::Access => "new_user_connection",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Register => "/api/v1/hooks/new-proxy",
            Self::Close => "/api/v1/hooks/close-proxy",
            Self::Access => "/api/v1/hooks/new-user-connection",
        }
    }

    fn audit_action(self) -> &'static str {
        match self {
            Self::Register => "new_proxy_hook",
            Self::Close => "close_proxy_hook",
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
    #[serde(skip_serializing_if = "Option::is_none")]
    source_ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_id: Option<&'a str>,
}

impl ServerHooks {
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
        let final_label = decide(state, chain, Event::Register, message).await?;
        Ok(final_label.filter(|value| value != label))
    }

    /// 资源删除或停用完成后发送。扩展端异常只记入审计。
    pub async fn close_mapping(&self, state: &State, owner: &str, route: HookRoute<'_>) {
        if let Some(chain) = self.routes.close.0.as_deref() {
            let message = payload(Event::Close, owner, route);
            let _ = decide(state, chain, Event::Close, message).await;
        }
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
            decide(state, chain, Event::Access, message).await?;
        }
        Ok(())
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
        source_ip: None,
        device_id: None,
    }
}

async fn decide(
    state: &State,
    chain: &Chain,
    event: Event,
    message: Payload<'_>,
) -> Result<Option<String>> {
    let owner = message.owner;
    let path = message.route.path;
    match run_chain(chain, event, message).await {
        Ok(label) => Ok(label),
        Err(failure) => {
            state
                .history
                .operation(owner, path, event.audit_action(), failure.reason());
            let message = match event {
                Event::Register => "映射未通过注册策略",
                Event::Close => "映射关闭通知失败",
                Event::Access => "业务连接未通过准入策略",
            };
            anyhow::bail!(message)
        }
    }
}

async fn run_chain(
    chain: &Chain,
    event: Event,
    mut message: Payload<'_>,
) -> Result<Option<String>, HookFailure> {
    let _slot = chain.slots.try_acquire().map_err(|_| HookFailure::Busy)?;
    let modifies_label = matches!(event, Event::Register);
    timeout(chain.deadline, async {
        let mut first_failure = None;
        for &endpoint in &chain.endpoints {
            let raw = serde_json::to_vec(&message).map_err(|_| HookFailure::Unavailable)?;
            let result = exchange(endpoint, event.path(), Bytes::from(raw), modifies_label).await;
            match result {
                Ok(None) => {}
                Ok(Some(label)) if valid_label(&label) => message.label = Some(label),
                Ok(Some(_)) => return Err(HookFailure::InvalidResponse),
                Err(failure) if matches!(event, Event::Close) => {
                    // 关闭继续通知后续扩展，不能因一个扩展拒绝而恢复发布。
                    first_failure.get_or_insert(failure);
                }
                Err(failure) => return Err(failure),
            }
        }
        match first_failure {
            Some(failure) => Err(failure),
            None => Ok(message.label),
        }
    })
    .await
    .map_err(|_| HookFailure::Timeout)?
}

fn valid_label(label: &str) -> bool {
    !label.trim().is_empty() && label.len() <= 120 && !label.chars().any(char::is_control)
}

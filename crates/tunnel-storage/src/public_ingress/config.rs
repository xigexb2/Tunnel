//! 公共入口业务选项及规范化

use super::origin::{WebOrigin, valid_prefix};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::SocketAddr};
use tunnel_protocol::{http_headers, proxy_protocol, relay_protocol::RelayProtocol};

pub const MAX_PUBLIC_BACKENDS: usize = 8;

/// 公网路由类型，区分 Web 转发、TLS 透传和 WebSocket 业务
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PublicKind {
    Http,
    Https,
    Tcpmux,
    Ws,
    Wss,
}

impl PublicKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Tcpmux => "tcpmux",
            Self::Ws => "ws",
            Self::Wss => "wss",
        }
    }
    pub fn is_socket(self) -> bool {
        matches!(self, Self::Ws | Self::Wss)
    }
}

/// 公网路由的候选业务提供端与目标地址
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicBackend {
    pub provider: String,
    pub target: String,
}

/// 公网域名下的入口、目标与可选负载均衡策略
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicRouteConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_id: Option<uuid::Uuid>,
    pub label: String,
    pub host: String,
    pub kind: PublicKind,
    pub provider: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    /// 公网入口节点编号列表，空值表示由服务端承载入口。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ingress_endpoints: Vec<String>,
    /// 端点独占监听使用的传输协议。Web 路由继续使用 web_tls 和 web_http3。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_protocol: Option<tunnel_protocol::endpoint_ingress::Kind>,
    /// 兼容内部单节点判断，始终取入口节点列表首项。
    #[serde(default, skip_serializing)]
    pub ingress_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub web_tls: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub web_http3: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_proxy: Option<super::WebProxyOptions>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<PublicSocketTarget>,
    pub enabled: bool,
    /// 公网 HTTP 路由的 WAF 覆盖。缺省时继承所属客户端 WAF 开关。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf_enabled: Option<bool>,
    #[serde(default = "root_path")]
    pub path: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub route_user: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub request_header_rules: Vec<http_headers::Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_header_rules: Vec<http_headers::Rule>,
    /// 只有可信注册钩子可以给路由写入此字段。
    #[serde(skip)]
    pub registered_hook_headers: http_headers::hooks::HookHeaders,
    #[serde(default)]
    pub force_https: bool,
    #[serde(default)]
    pub connect_passthrough: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol: Option<proxy_protocol::Version>,
    #[serde(default)]
    pub relay_protocol: Option<RelayProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_compression: Option<bool>,
    #[serde(default)]
    pub health_check: Option<PublicHealthCheck>,
    /// 与主目标共用公网路由认证、安全组和健康检查的额外目标
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backends: Vec<PublicBackend>,
}

fn root_path() -> String {
    "/".into()
}

mod endpoint;
mod headers;
mod health;
mod socket;

pub use health::{PublicHealthCheck, PublicHealthKind};
pub use socket::{PublicSocketProtocol, PublicSocketTarget};

impl PublicRouteConfig {
    /// 按调度顺序借用提供端和目标，WebSocket 路由使用专用目标列表
    pub fn members(&self) -> impl Iterator<Item = (&str, &str)> {
        self.members_except_socket().into_iter().flatten().chain(
            self.targets
                .iter()
                .map(|target| (target.provider.as_str(), target.target.as_str())),
        )
    }

    fn members_except_socket(&self) -> Option<impl Iterator<Item = (&str, &str)>> {
        (!self.kind.is_socket()).then(|| {
            std::iter::once((self.provider.as_str(), self.target.as_str())).chain(
                self.backends
                    .iter()
                    .map(|member| (member.provider.as_str(), member.target.as_str())),
            )
        })
    }

    /// 按与调度顺序一致的零基索引读取提供端和目标，调用方须保证索引有效
    pub fn member(&self, index: usize) -> (&str, &str) {
        if self.kind.is_socket() {
            let member = &self.targets[index];
            (&member.provider, &member.target)
        } else if index == 0 {
            (&self.provider, &self.target)
        } else {
            let member = &self.backends[index - 1];
            (&member.provider, &member.target)
        }
    }

    /// 校验固定目标、业务组合及入站转发边界；调用后字段可安全参与路由键计算
    pub fn normalize(&mut self) -> Result<()> {
        self.host = super::normalize_public_domain(&self.host)?;
        if self.ingress_endpoints.is_empty() {
            if let Some(endpoint) = self.ingress_endpoint.take() {
                self.ingress_endpoints.push(endpoint);
            }
        }
        self.ingress_endpoints = self
            .ingress_endpoints
            .iter()
            .map(|endpoint| endpoint.trim().to_owned())
            .collect();
        ensure!(self.ingress_endpoints.len() <= 64, "入口节点最多选择 64 个");
        let mut seen = HashSet::with_capacity(self.ingress_endpoints.len());
        for endpoint in &self.ingress_endpoints {
            ensure!(
                !endpoint.is_empty()
                    && endpoint.len() <= 36
                    && endpoint
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
                "入口端点编号无效"
            );
            ensure!(seen.insert(endpoint), "入口端点不能重复");
        }
        self.ingress_endpoint = self.ingress_endpoints.first().cloned();
        self.validate_listener_port()?;
        self.normalize_web_proxy()?;
        ensure!(
            (!self.web_tls || self.kind == PublicKind::Http)
                && (!self.web_http3 || self.web_tls)
                && (!self.force_https || self.web_tls),
            "HTTPS 仅适用于 Web 反向代理，HTTP/3 和 HTTPS 跳转需要启用 HTTPS"
        );
        ensure!(
            self.waf_enabled.is_none() || self.kind == PublicKind::Http,
            "WAF 仅适用于服务端终止的 HTTP 公网业务"
        );
        self.label = self.label.trim().to_owned();
        ensure!(
            !self.label.is_empty()
                && self.label.len() <= 120
                && !self.label.chars().any(char::is_control),
            "路由名称需要 1–120 字节且不能包含控制字符"
        );
        if self.kind.is_socket() {
            self.normalize_socket()?;
        } else {
            ensure!(
                self.port.is_none() && self.targets.is_empty(),
                "仅 WS/WSS 可设置入口端口和多协议目标"
            );
            self.normalize_backends()?;
        }
        ensure!(
            valid_prefix(&self.path),
            "HTTP 路径需要规范的绝对路径，最多 128 字节"
        );
        for user in [self.username.as_deref(), self.route_user.as_deref()]
            .into_iter()
            .flatten()
        {
            ensure!(
                !user.is_empty()
                    && user.len() <= 128
                    && !user.contains(':')
                    && !user.chars().any(char::is_control),
                "HTTP 用户名无效"
            );
        }
        if let Some(user) = self.route_user.as_deref()
            && let Some(username) = self.username.as_deref()
        {
            ensure!(user == username, "路由用户名必须和认证用户名一致");
        }
        let has_http_options = !self.request_header_rules.is_empty()
            || !self.response_header_rules.is_empty()
            || self.force_https
            || (self.path != "/" && !self.kind.is_socket());
        ensure!(
            !has_http_options || self.kind == PublicKind::Http,
            "只有 HTTP 支持路径与 HTTP 头选项"
        );
        ensure!(
            self.kind != PublicKind::Https
                || (self.username.is_none() && self.route_user.is_none()),
            "HTTPS 透传不能读取 HTTP 用户名"
        );
        ensure!(
            !self.connect_passthrough || self.kind == PublicKind::Tcpmux,
            "只有 TCPMUX 支持 CONNECT 透传"
        );
        ensure!(
            self.registered_hook_headers.is_empty() || self.kind == PublicKind::Http,
            "仅 HTTP 支持注册钩子注解"
        );
        crate::mappings::provider::validate_public(self)?;
        self.validate_endpoint()?;
        self.registered_hook_headers.validate()?;
        self.normalize_route_headers()?;
        if let Some(check) = &mut self.health_check {
            check.normalize_public(self.kind, &self.targets)?;
        }
        Ok(())
    }

    /// WebSocket 路径沿用父入口端口，其余业务直接从路由取端口。
    pub fn listener_port(&self) -> Option<u16> {
        if self.kind.is_socket() {
            self.port
        } else {
            self.listen_port
        }
    }

    /// 每种业务都必须绑定唯一明确的端口池资源。
    pub fn validate_listener_port(&self) -> Result<()> {
        ensure!(
            self.listener_port().is_some_and(|port| port != 0),
            "请从端口池选择有效的业务监听端口"
        );
        ensure!(
            self.port.is_none() || self.listen_port.is_none(),
            "入口端口与路由监听端口不能同时指定"
        );
        Ok(())
    }

    fn normalize_backends(&mut self) -> Result<()> {
        ensure!(
            self.backends.len() < MAX_PUBLIC_BACKENDS,
            "单个公网路由最多配置 8 个目标"
        );
        let mut targets = HashSet::with_capacity(self.backends.len() + 1);
        let mut websocket = None;
        for (provider, target) in std::iter::once((&mut self.provider, &mut self.target)).chain(
            self.backends
                .iter_mut()
                .map(|member| (&mut member.provider, &mut member.target)),
        ) {
            let id = crate::mappings::provider::normalize(provider)?;
            *target = if self.kind == PublicKind::Http {
                let origin = WebOrigin::parse(target)?;
                // 同一组的全部成员必须接受相同类型的请求，避免轮询后随机拒绝普通 HTTP。
                ensure!(
                    *websocket.get_or_insert(origin.websocket) == origin.websocket,
                    crate::WebProxyError("WS/WSS 专用目标不能与普通 Web 目标混用")
                );
                origin.normalized()
            } else {
                let address = target
                    .parse::<SocketAddr>()
                    .context("公网路由目标地址无效")?;
                tunnel_protocol::validate_target(address)?;
                address.to_string()
            };
            ensure!(targets.insert((id, target.clone())), "公网路由目标重复");
        }
        Ok(())
    }
}

#[derive(Clone, Serialize)]
pub struct PublicRoute {
    pub id: String,
    pub owner: String,
    pub revision: i64,
    pub config: PublicRouteConfig,
    pub requires_password: bool,
    #[serde(skip)]
    pub password_hash: Option<String>,
}

impl PublicRoute {
    pub(crate) const RUNTIME_PREFIX: &'static str = "/_xigexb/public/";

    /// 供现有安全组及流量协调器使用，不与用户映射路径冲突
    pub fn runtime_path(&self) -> String {
        format!("{}{}", Self::RUNTIME_PREFIX, self.id)
    }

    /// 从内部运行路径提取公网路由编号，供入口授权二次校验使用。
    pub fn runtime_id(path: &str) -> Option<&str> {
        path.strip_prefix(Self::RUNTIME_PREFIX)
            .filter(|id| !id.is_empty() && !id.contains('/'))
    }
}

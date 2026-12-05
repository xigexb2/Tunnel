//! 公共入口业务选项及规范化

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    net::{Ipv4Addr, SocketAddr},
};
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

    /// WS 和 WSS 与 HTTP 共享监听器生命周期。
    pub fn listener_kind(self) -> Self {
        if self.is_socket() { Self::Http } else { self }
    }
}

/// 公网后端探测使用的连接或 HTTP 检查类型
#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PublicHealthKind {
    Tcp,
    Http,
}

/// 公网后端的周期探测阈值及时间约束
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicHealthCheck {
    pub kind: PublicHealthKind,
    pub interval_seconds: u32,
    pub timeout_seconds: u32,
    pub failure_threshold: u16,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

impl PublicHealthCheck {
    pub(crate) fn normalize(&mut self, route_kind: PublicKind) -> Result<()> {
        ensure!(
            (1..=3600).contains(&self.interval_seconds),
            "健康检查间隔需要 1–3600 秒"
        );
        ensure!(
            (1..=30).contains(&self.timeout_seconds)
                && self.timeout_seconds <= self.interval_seconds,
            "健康检查超时需要 1–30 秒且不能超过检查间隔"
        );
        ensure!(
            (1..=20).contains(&self.failure_threshold),
            "健康检查失败阈值需要 1–20 次"
        );
        if self.kind == PublicHealthKind::Tcp {
            ensure!(
                self.path.is_none() && self.headers.is_empty(),
                "TCP 健康检查不支持请求路径和请求头"
            );
            return Ok(());
        }
        ensure!(
            route_kind == PublicKind::Http,
            "HTTP 健康检查需要 HTTP 路由"
        );
        let path = self.path.get_or_insert_with(root_path);
        ensure!(
            path.starts_with('/')
                && !path.starts_with("//")
                && path.len() <= 512
                && path
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && byte != b'#')
                && path.parse::<http::uri::PathAndQuery>().is_ok(),
            "健康检查路径需要有效的绝对路径，最多 512 字节"
        );
        normalize_headers(&mut self.headers)?;
        ensure!(
            self.headers
                .iter()
                .map(|(name, value)| name.len() + value.len())
                .sum::<usize>()
                <= 8192,
            "健康检查请求头总长度超过 8192 字节"
        );
        Ok(())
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub web_tls: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub web_http3: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<PublicSocketTarget>,
    pub enabled: bool,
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

mod headers;
mod socket;

use headers::normalize_headers;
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
        self.validate_listener_port()?;
        ensure!(
            (!self.web_tls || self.kind == PublicKind::Http)
                && (!self.web_http3 || self.web_tls)
                && (!self.force_https || self.web_tls),
            "HTTPS 仅适用于 Web 反向代理，HTTP/3 和 HTTPS 跳转需要启用 HTTPS"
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
            self.path.starts_with('/')
                && self.path.len() <= 128
                && !self.path.contains("//")
                && self.path.split('/').all(|segment| {
                    !matches!(segment, "." | "..")
                        && segment.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&byte)
                        })
                }),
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
        self.registered_hook_headers.validate()?;
        self.normalize_route_headers()?;
        if let Some(check) = &mut self.health_check {
            check.normalize(self.kind)?;
        }
        Ok(())
    }

    /// Web 反向代理和 TCPMUX 必须指定端口池中的监听端口。
    pub fn validate_listener_port(&self) -> Result<()> {
        match self.kind {
            PublicKind::Http | PublicKind::Tcpmux => ensure!(
                self.listen_port.is_some_and(|port| port != 0),
                "请从端口池选择 Web 或 TCPMUX 业务监听端口"
            ),
            _ => ensure!(self.listen_port.is_none(), "该协议未使用共享业务监听端口"),
        }
        Ok(())
    }

    fn normalize_backends(&mut self) -> Result<()> {
        ensure!(
            self.backends.len() < MAX_PUBLIC_BACKENDS,
            "单个公网路由最多配置 8 个目标"
        );
        let mut targets = HashSet::with_capacity(self.backends.len() + 1);
        for (provider, target) in std::iter::once((&mut self.provider, &mut self.target)).chain(
            self.backends
                .iter_mut()
                .map(|member| (&mut member.provider, &mut member.target)),
        ) {
            let id = uuid::Uuid::parse_str(provider).context("提供端 ID 无效")?;
            *provider = id.to_string();
            *target = target
                .parse::<SocketAddr>()
                .context("公网路由目标地址无效")?
                .to_string();
            tunnel_protocol::validate_target(target.parse()?)?;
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
    /// 供现有安全组及流量协调器使用，不与用户映射路径冲突
    pub fn runtime_path(&self) -> String {
        format!("/_xigexb/public/{}", self.id)
    }
}

/// 域名比较使用 ASCII 大小写折叠，且接受 DNS 绝对名称的一个末尾点
pub fn normalize_public_host(host: &str) -> Result<String> {
    let host = host.strip_suffix('.').unwrap_or(host);
    ensure!(!host.is_empty() && host.len() <= 253, "域名长度无效");
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip.to_string());
    }
    let mut count = 0;
    for label in host.split('.') {
        count += 1;
        ensure!(
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
            "域名标签无效，国际化域名应使用 Punycode"
        );
    }
    ensure!(count <= 32, "域名标签数超过 32");
    Ok(host.to_ascii_lowercase())
}

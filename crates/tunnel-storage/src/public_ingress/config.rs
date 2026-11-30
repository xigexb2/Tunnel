//! 公共入口业务选项及规范化

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    net::{Ipv4Addr, SocketAddr},
};
use tunnel_protocol::proxy_protocol;

pub const MAX_PUBLIC_BACKENDS: usize = 8;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PublicKind {
    Http,
    Https,
    Tcpmux,
}

impl PublicKind {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Tcpmux => "tcpmux",
        }
    }
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PublicHealthKind {
    Tcp,
    Http,
}

#[derive(Clone, Deserialize, Serialize)]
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
    fn normalize(&mut self, route_kind: PublicKind) -> Result<()> {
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

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicBackend {
    pub provider: String,
    pub target: SocketAddr,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicRouteConfig {
    pub label: String,
    pub host: String,
    pub kind: PublicKind,
    pub provider: String,
    pub target: SocketAddr,
    pub enabled: bool,
    #[serde(default = "root_path")]
    pub path: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub route_user: Option<String>,
    #[serde(default)]
    pub rewrite_host: Option<String>,
    #[serde(default)]
    pub request_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub force_https: bool,
    #[serde(default)]
    pub connect_passthrough: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol: Option<proxy_protocol::Version>,
    #[serde(default)]
    pub health_check: Option<PublicHealthCheck>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backends: Vec<PublicBackend>,
}

fn root_path() -> String {
    "/".into()
}

impl PublicRouteConfig {
    pub fn members(&self) -> impl Iterator<Item = (&str, SocketAddr)> {
        std::iter::once((self.provider.as_str(), self.target)).chain(
            self.backends
                .iter()
                .map(|member| (member.provider.as_str(), member.target)),
        )
    }

    pub fn member(&self, index: usize) -> (&str, SocketAddr) {
        if index == 0 {
            (&self.provider, self.target)
        } else {
            let member = &self.backends[index - 1];
            (&member.provider, member.target)
        }
    }

    /// 校验固定目标、业务组合及入站转发边界；调用后字段可安全参与路由键计算
    pub fn normalize(&mut self) -> Result<()> {
        self.host = super::normalize_public_domain(&self.host)?;
        self.label = self.label.trim().to_owned();
        ensure!(
            !self.label.is_empty()
                && self.label.len() <= 120
                && !self.label.chars().any(char::is_control),
            "路由名称需要 1–120 字节且不能包含控制字符"
        );
        self.normalize_backends()?;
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
        let has_http_options = self.rewrite_host.is_some()
            || !self.request_headers.is_empty()
            || !self.response_headers.is_empty()
            || self.force_https
            || self.path != "/";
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
            self.proxy_protocol.is_none()
                || matches!(self.kind, PublicKind::Https | PublicKind::Tcpmux),
            "公网 PROXY 协议仅支持 HTTPS 透传和 TCPMUX"
        );
        if let Some(host) = &mut self.rewrite_host {
            let authority: http::uri::Authority = host.parse().context("改写的 Host 无效")?;
            let dns = normalize_public_host(authority.host())?;
            *host = if let Some(port) = authority.port_u16() {
                ensure!(port > 0, "改写的 Host 需要有效端口");
                format!("{dns}:{port}")
            } else {
                ensure!(
                    authority.as_str() == authority.host(),
                    "改写的 Host 端口无效"
                );
                dns
            };
        }
        normalize_headers(&mut self.request_headers)?;
        normalize_headers(&mut self.response_headers)?;
        if let Some(check) = &mut self.health_check {
            check.normalize(self.kind)?;
        }
        Ok(())
    }

    fn normalize_backends(&mut self) -> Result<()> {
        ensure!(
            self.backends.len() < MAX_PUBLIC_BACKENDS,
            "单个公网路由最多配置 8 个目标"
        );
        ensure!(
            self.backends.is_empty() || self.kind == PublicKind::Http,
            "只有 HTTP 公网路由支持多目标"
        );
        let mut targets = HashSet::with_capacity(self.backends.len() + 1);
        for (provider, target) in std::iter::once((&mut self.provider, self.target)).chain(
            self.backends
                .iter_mut()
                .map(|member| (&mut member.provider, member.target)),
        ) {
            let id = uuid::Uuid::parse_str(provider).context("提供端 ID 无效")?;
            *provider = id.to_string();
            tunnel_protocol::validate_target(target)?;
            ensure!(targets.insert((id, target)), "公网路由目标重复");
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

fn normalize_headers(headers: &mut BTreeMap<String, String>) -> Result<()> {
    ensure!(headers.len() <= 24, "单个方向最多支持 24 个改写头");
    let mut normalized = BTreeMap::new();
    for (name, value) in std::mem::take(headers) {
        let name = http::HeaderName::from_bytes(name.as_bytes()).context("改写头名称无效")?;
        let name = name.as_str();
        ensure!(
            !matches!(
                name,
                "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "upgrade"
                    | "content-length"
                    | "host"
                    | "forwarded"
                    | "authorization"
            ) && !name.starts_with("x-forwarded-")
                && !name.starts_with("sec-websocket-"),
            "不允许改写连接控制、认证、握手或来源头"
        );
        ensure!(value.len() <= 1024 && name.len() <= 64, "改写头过长");
        http::HeaderValue::from_str(&value).context("改写头内容无效")?;
        ensure!(
            normalized.insert(name.into(), value).is_none(),
            "改写头重复"
        );
    }
    *headers = normalized;
    Ok(())
}

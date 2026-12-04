//! 校验公网代理允许改写的 HTTP 头。

use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;
use tunnel_protocol::http_headers::{self, Destination};

use super::{PublicRouteConfig, normalize_public_host};

impl PublicRouteConfig {
    pub(super) fn normalize_route_headers(&mut self) -> Result<()> {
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
        http_headers::validate(&self.request_header_rules, Destination::ProxyRequest)?;
        http_headers::validate(&self.response_header_rules, Destination::ProxyResponse)
    }
}

pub(super) fn normalize_headers(headers: &mut BTreeMap<String, String>) -> Result<()> {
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
                    | "expect"
                    | "host"
                    | "forwarded"
                    | "x-real-ip"
                    | "authorization"
            ) && !name.starts_with("x-forwarded-")
                && !name.starts_with(http_headers::hooks::HEADER_PREFIX)
                && !name.starts_with("sec-websocket-"),
            "不允许改写连接控制、认证、握手、来源或钩子保留头"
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

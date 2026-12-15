//! Web 回源地址在保存和拨号时共用解析规则，域名由提供端解析。

use crate::WebProxyError;
use anyhow::{Context, Result, bail, ensure};
use std::net::SocketAddr;

/// 同一候选成员的拨号地址、TLS 身份和 HTTP 转发策略。
#[derive(Clone, Debug)]
pub struct WebOrigin {
    /// 下发给提供端的主机与非零端口，不含协议和路径。
    pub endpoint: String,
    /// 证书校验使用的主机，不随请求头改写。
    pub host: String,
    /// URL 对应的默认 Host，裸地址保留来访 Host。
    pub authority: Option<String>,
    /// 缺省时保留请求路径，显式根路径表示移除匹配的路由前缀。
    pub path: Option<String>,
    pub tls: bool,
    pub websocket: bool,
}

impl WebOrigin {
    /// 裸地址必须显式指定端口。URL 只接受主机、可选端口与规范路径。
    pub fn parse(target: &str) -> Result<Self> {
        ensure!(
            target.len() <= 512,
            WebProxyError("Web 回源地址最多 512 字节")
        );
        let Some((scheme, rest)) = target.split_once("://") else {
            return Self::bare(target);
        };
        let (tls, websocket) = match scheme.to_ascii_lowercase().as_str() {
            "http" => (false, false),
            "https" => (true, false),
            "ws" => (false, true),
            "wss" => (true, true),
            _ => bail!(WebProxyError("Web 回源协议仅支持 HTTP、HTTPS、WS 和 WSS")),
        };
        let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        ensure!(
            path.is_empty() || valid_prefix(path),
            WebProxyError("回源路径需要规范的绝对路径，最多 128 字节，不支持查询和片段")
        );
        let default = if tls { 443 } else { 80 };
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, parse_port(port)?),
            None => (authority, default),
        };
        let (host, endpoint) = normalize_endpoint(host, port)?;
        let authority = if port == default {
            host.clone()
        } else {
            endpoint.clone()
        };
        Ok(Self {
            endpoint,
            host,
            authority: Some(authority),
            path: (!path.is_empty()).then(|| path.to_owned()),
            tls,
            websocket,
        })
    }

    fn bare(target: &str) -> Result<Self> {
        let (host, endpoint) = if let Ok(address) = target.parse::<SocketAddr>() {
            tunnel_protocol::validate_target(address).context(WebProxyError("回源地址无效"))?;
            (address.ip().to_string(), address.to_string())
        } else {
            let (host, port) = target
                .split_once(':')
                .context(WebProxyError("裸回源地址需要主机和端口"))?;
            normalize_endpoint(host, parse_port(port)?)?
        };
        Ok(Self {
            endpoint,
            host,
            authority: None,
            path: None,
            tls: false,
            websocket: false,
        })
    }

    /// 统一主机大小写和缺省端口，使同一成员的等价写法只保留一个调度位置。
    pub(super) fn normalized(self) -> String {
        let Some(authority) = self.authority else {
            return self.endpoint;
        };
        let scheme = match (self.tls, self.websocket) {
            (false, false) => "http",
            (true, false) => "https",
            (false, true) => "ws",
            (true, true) => "wss",
        };
        format!(
            "{scheme}://{authority}{}",
            self.path.as_deref().unwrap_or_default()
        )
    }
}

fn parse_port(port: &str) -> Result<u16> {
    port.parse::<u16>()
        .ok()
        .filter(|&value| value != 0 && port.bytes().all(|byte| byte.is_ascii_digit()))
        .context(WebProxyError("回源端口须在 1–65535"))
}

fn normalize_endpoint(host: &str, port: u16) -> Result<(String, String)> {
    let mut endpoint = format!("{host}:{port}");
    tunnel_protocol::validate_target_endpoint(&endpoint)
        .context(WebProxyError("回源主机需要有效的 IPv4 地址或 ASCII 域名"))?;
    endpoint.make_ascii_lowercase();
    let host = if let Some(name) = host.strip_suffix('.') {
        endpoint.remove(name.len());
        &endpoint[..name.len()]
    } else {
        &endpoint[..host.len()]
    }
    .to_owned();
    Ok((host, endpoint))
}

/// 路由与替换前缀采用相同的字符集，避免转义和点段改变路径层次。
pub(super) fn valid_prefix(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 128
        && !path.contains("//")
        && path.split('/').all(|segment| {
            !matches!(segment, "." | "..")
                && segment.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&byte)
                })
        })
}

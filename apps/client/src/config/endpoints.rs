//! 原生角色入口的语法和分离校验

use anyhow::{Context, Result, bail, ensure};
use axum::http::Uri;
use tunnel_device_identity::{DialConfig, server_authority};
use tunnel_protocol::{
    DEFAULT_CONTROL_PORT, DEFAULT_RELAY_PORT,
    relay_protocol::{DEFAULT_KCP_RELAY_PORT, RelayProtocol, RelayProtocols},
};

/// 拨号前已确认传输方案的主、中继和探测地址
pub struct RelayEndpoints {
    pub primary: String,
    pub additional: Vec<String>,
    pub automatic_fallback: Option<String>,
}

/// 解析原生中继相关地址，拒绝协议或端点冲突
pub fn resolve_relay_endpoints(
    dial: &DialConfig,
    control: &str,
    gateway: Option<&str>,
    default: Option<String>,
    additional: Vec<String>,
) -> Result<Option<RelayEndpoints>> {
    let automatic_protocols = default
        .as_deref()
        .is_none_or(|endpoint| !endpoint.contains("://"))
        && additional.is_empty();
    // 自动回退与端口冲突检查必须使用与最终拨号相同的地址。
    let default = default.as_deref().map(relay_endpoint).transpose()?;
    let mut additional = additional
        .iter()
        .map(|addr| relay_endpoint(addr))
        .collect::<Result<Vec<_>>>()?;
    let mut automatic_fallback = None;
    let primary = match default {
        Some(endpoint) => Some(endpoint),
        None => {
            if let Some(index) = additional
                .iter()
                .position(|endpoint| endpoint.starts_with("kcp://"))
            {
                Some(additional.remove(index))
            } else {
                let fallback = match additional.first() {
                    Some(endpoint) => Some(endpoint.clone()),
                    None => default_stream_endpoint(dial, control, gateway)?,
                };
                match default_kcp_endpoint(dial, control, gateway, control)? {
                    Some(kcp) => {
                        automatic_fallback = fallback;
                        Some(kcp)
                    }
                    None if !additional.is_empty() => Some(additional.remove(0)),
                    None => fallback,
                }
            }
        }
    };
    let Some(primary) = primary else {
        ensure!(
            additional.is_empty(),
            "额外中继需要配置 tunnel_server_relay_endpoint"
        );
        return Ok(None);
    };
    let mut supported = RelayProtocols::new(RelayProtocol::from_endpoint(&primary)?);
    for endpoint in &additional {
        supported.insert(RelayProtocol::from_endpoint(endpoint)?)?;
    }
    for endpoint in std::iter::once(primary.as_str()).chain(additional.iter().map(String::as_str)) {
        dial.validate_relay(endpoint)?;
        ensure_separate_endpoints(control, endpoint)?;
        if let Some(gateway) = gateway {
            ensure_separate_endpoints(gateway, endpoint)?;
        }
    }
    if automatic_protocols {
        if let Some(endpoint) = default_quic_endpoint(dial, control, gateway, &primary)? {
            additional.push(endpoint);
            supported.insert(RelayProtocol::Quic)?;
        }
        if !supported.contains(RelayProtocol::Kcp)
            && let Some(endpoint) = default_kcp_endpoint(dial, control, gateway, &primary)?
        {
            additional.push(endpoint);
            supported.insert(RelayProtocol::Kcp)?;
        }
    }
    Ok(Some(RelayEndpoints {
        primary,
        additional,
        automatic_fallback,
    }))
}

fn default_quic_endpoint(
    dial: &DialConfig,
    control: &str,
    gateway: Option<&str>,
    source: &str,
) -> Result<Option<String>> {
    let uri: Uri = source.parse()?;
    let host = uri.host().context("入口缺少主机")?;
    // 裸主机带自定义端口时，TLS、QUIC 共用该端口；默认端口仍为 9652。
    let port = match uri.scheme_str() {
        Some("kcp") => DEFAULT_RELAY_PORT,
        _ => uri.port_u16().unwrap_or(DEFAULT_RELAY_PORT),
    };
    Ok(automatic_endpoint(
        dial,
        control,
        gateway,
        endpoint_with_host("quic", host, port)?,
    ))
}

fn default_kcp_endpoint(
    dial: &DialConfig,
    control: &str,
    gateway: Option<&str>,
    source: &str,
) -> Result<Option<String>> {
    let uri: Uri = source.parse()?;
    let host = uri.host().context("入口缺少主机")?;
    // 服务端的 KCP 监听独立于 TCP/QUIC 中继，不能根据自定义 relay 端口猜测。
    let port = DEFAULT_KCP_RELAY_PORT;
    Ok(automatic_endpoint(
        dial,
        control,
        gateway,
        endpoint_with_host("kcp", host, port)?,
    ))
}

fn default_stream_endpoint(
    dial: &DialConfig,
    control: &str,
    gateway: Option<&str>,
) -> Result<Option<String>> {
    let uri: Uri = control.parse()?;
    let host = uri.host().context("入口缺少主机")?;
    let scheme = match uri.scheme_str() {
        Some("ws") => "ws",
        Some("wss") => "wss",
        _ => "tls",
    };
    Ok(automatic_endpoint(
        dial,
        control,
        gateway,
        endpoint_with_host(scheme, host, DEFAULT_RELAY_PORT)?,
    ))
}

fn endpoint_with_host(scheme: &str, host: &str, port: u16) -> Result<String> {
    let address = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let authority = server_authority(&address, port).context("中继入口主机无效")?;
    Ok(format!("{scheme}://{authority}"))
}

fn automatic_endpoint(
    dial: &DialConfig,
    control: &str,
    gateway: Option<&str>,
    endpoint: String,
) -> Option<String> {
    // 默认中继仍遵守拨号策略，并与其它角色入口分离。
    let allowed = dial.validate_relay(&endpoint).is_ok()
        && ensure_separate_endpoints(control, &endpoint).is_ok()
        && gateway.is_none_or(|addr| ensure_separate_endpoints(addr, &endpoint).is_ok());
    allowed.then_some(endpoint)
}

/// 原生控制入口的默认端口由网关角色决定，包括 WS 和 WSS。
pub fn control_endpoint(endpoint: &str) -> Result<String> {
    let (scheme, address) = endpoint.split_once("://").unwrap_or(("tls", endpoint));
    let (scheme, default_port) = match scheme.to_ascii_lowercase().as_str() {
        "tls" => ("tls".to_owned(), DEFAULT_CONTROL_PORT),
        "tcp" => ("tcp".to_owned(), DEFAULT_CONTROL_PORT),
        "ws" => ("ws".to_owned(), 80),
        "wss" => ("wss".to_owned(), 443),
        "http" => ("ws".to_owned(), 80),
        "https" => ("wss".to_owned(), 443),
        _ => bail!("控制入口支持 wss、tls（tcp）、ws、http 和 https"),
    };
    let authority = server_authority(address, default_port).context("控制入口地址无效")?;
    Ok(format!("{scheme}://{authority}"))
}

/// 从控制入口推导默认 HTTP/3 领证地址，允许外部只配置一个服务端主端点。
pub fn web_endpoint(control: &str) -> Result<String> {
    let uri: Uri = control.parse().context("服务端控制端点无效")?;
    let authority = uri.authority().context("服务端控制端点缺少主机")?;
    let port = match uri.scheme_str() {
        Some("wss") => authority
            .port_u16()
            .unwrap_or(tunnel_protocol::DEFAULT_WEB_PORT),
        _ => tunnel_protocol::DEFAULT_WEB_PORT,
    };
    let host = authority.host();
    let authority = server_authority(host, port).context("服务端领证端点无效")?;
    Ok(format!("https://{authority}"))
}

fn relay_endpoint(endpoint: &str) -> Result<String> {
    let (scheme, address) = endpoint.split_once("://").unwrap_or(("tls", endpoint));
    let (scheme, default_port) = match scheme.to_ascii_lowercase().as_str() {
        "kcp" => ("kcp", DEFAULT_KCP_RELAY_PORT),
        "wss" => ("wss", DEFAULT_RELAY_PORT),
        "tls" => ("tls", DEFAULT_RELAY_PORT),
        "ws" => ("ws", DEFAULT_RELAY_PORT),
        "quic" => ("quic", DEFAULT_RELAY_PORT),
        "http" => ("http", DEFAULT_RELAY_PORT),
        "https" => ("https", DEFAULT_RELAY_PORT),
        _ => bail!("工作中继支持 wss、tls、ws、http、https、quic 和 kcp"),
    };
    let scheme = match scheme {
        "http" => "ws",
        "https" => "wss",
        value => value,
    };
    let authority = server_authority(address, default_port).context("工作中继地址无效")?;
    Ok(format!("{scheme}://{authority}"))
}

/// 同一底层传输的角色使用独立监听，外部 Web 代理可按固定路径分流。
pub fn ensure_separate_endpoints(first: &str, second: &str) -> Result<()> {
    let first: Uri = first.parse()?;
    let second: Uri = second.parse()?;
    let is_udp = |uri: &Uri| matches!(uri.scheme_str(), Some("quic" | "kcp"));
    let same_host = first
        .host()
        .zip(second.host())
        .is_some_and(|(first, second)| {
            first
                .trim_end_matches('.')
                .eq_ignore_ascii_case(second.trim_end_matches('.'))
        });
    let shared_web = matches!(
        (first.scheme_str(), second.scheme_str()),
        (Some("ws"), Some("ws")) | (Some("wss" | "https"), Some("wss" | "https"))
    );
    ensure!(
        !same_host
            || first.port_u16() != second.port_u16()
            || is_udp(&first) != is_udp(&second)
            || shared_web,
        "角色需要独立端口或按路径分流的双向 TLS Web 入口"
    );
    Ok(())
}

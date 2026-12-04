//! 原生角色入口的语法和分离校验

use anyhow::{Context, Result, bail, ensure};
use axum::http::Uri;
use tunnel_device_identity::DialConfig;
use tunnel_protocol::relay_protocol::{DEFAULT_KCP_RELAY_PORT, RelayProtocol, RelayProtocols};

pub fn resolve_relay_endpoints(
    dial: &DialConfig,
    control: &str,
    gateway: Option<&str>,
    default: Option<String>,
    mut additional: Vec<String>,
) -> Result<(Option<String>, Vec<String>)> {
    let default = match default {
        Some(endpoint) => Some(endpoint),
        None => match additional
            .iter()
            .position(|endpoint| endpoint.starts_with("kcp://"))
        {
            Some(index) => Some(additional.remove(index)),
            None => default_kcp_endpoint(dial, control, gateway, control)?,
        },
    };
    let Some(primary) = default.as_deref() else {
        ensure!(additional.is_empty(), "额外中继需要配置默认 relay_endpoint");
        return Ok((None, additional));
    };
    let mut supported = RelayProtocols::new(RelayProtocol::from_endpoint(primary)?);
    for endpoint in &additional {
        supported.insert(RelayProtocol::from_endpoint(endpoint)?)?;
    }
    for endpoint in std::iter::once(primary).chain(additional.iter().map(String::as_str)) {
        validate_endpoint(endpoint, true)?;
        dial.validate_relay(endpoint)?;
        ensure_separate_endpoints(control, endpoint)?;
        if let Some(gateway) = gateway {
            ensure_separate_endpoints(gateway, endpoint)?;
        }
    }
    if !supported.contains(RelayProtocol::Kcp)
        && let Some(endpoint) = default_kcp_endpoint(dial, control, gateway, primary)?
    {
        additional.push(endpoint);
    }
    Ok((default, additional))
}

fn default_kcp_endpoint(
    dial: &DialConfig,
    control: &str,
    gateway: Option<&str>,
    source: &str,
) -> Result<Option<String>> {
    let uri = endpoint_uri(source)?;
    let host = uri.host().context("入口缺少主机")?;
    let endpoint = format!("kcp://{host}:{DEFAULT_KCP_RELAY_PORT}");
    // 隐式 UDP 入口只适用于允许直连且地址不与其他角色重合的配置。
    let allowed = dial.validate_relay(&endpoint).is_ok()
        && ensure_separate_endpoints(control, &endpoint).is_ok()
        && gateway.is_none_or(|addr| ensure_separate_endpoints(addr, &endpoint).is_ok());
    Ok(allowed.then_some(endpoint))
}

/// 控制与工作中继各自支持显式声明的安全传输
pub fn validate_endpoint(endpoint: &str, relay: bool) -> Result<()> {
    let uri = endpoint_uri(endpoint)?;
    let explicit_port = uri.port_u16().is_some_and(|port| port != 0);
    let valid = match uri.scheme_str() {
        Some("wss") => uri.port_u16() != Some(0),
        Some("tls" | "ws") => explicit_port,
        Some("quic" | "kcp") if relay => explicit_port,
        Some("tcp") if !relay => explicit_port,
        _ => false,
    };
    ensure!(
        valid,
        "控制入口支持 wss、tls（tcp）和 ws；工作中继支持 wss、tls、ws、quic 和 kcp"
    );
    Ok(())
}

fn endpoint_uri(endpoint: &str) -> Result<Uri> {
    let uri: Uri = endpoint.parse().context("入口地址格式无效")?;
    let Some((_, address)) = endpoint.split_once("://") else {
        bail!("入口必须包含传输协议和主机");
    };
    ensure!(
        !address.is_empty()
            && !address.contains(['/', '?', '#', '@'])
            && uri.host().is_some_and(|host| !host.is_empty()),
        "入口只能设置协议、主机及端口"
    );
    Ok(uri)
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
            || first.port_u16().unwrap_or(443) != second.port_u16().unwrap_or(443)
            || is_udp(&first) != is_udp(&second)
            || shared_web,
        "角色需要独立端口或按路径分流的双向 TLS Web 入口"
    );
    Ok(())
}

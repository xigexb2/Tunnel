//! 原生角色入口的语法和分离校验

use anyhow::{Context, Result, bail, ensure};
use axum::http::Uri;
use tunnel_device_identity::DialConfig;
use tunnel_protocol::relay_protocol::{RelayProtocol, RelayProtocols};

pub fn validate_relay_endpoints(
    dial: &DialConfig,
    control: &str,
    gateway: Option<&str>,
    default: Option<&str>,
    additional: &[String],
) -> Result<()> {
    let Some(default) = default else {
        ensure!(additional.is_empty(), "额外中继需要配置默认 relay_endpoint");
        return Ok(());
    };
    let mut supported = RelayProtocols::new(RelayProtocol::from_endpoint(default)?);
    for endpoint in additional {
        supported.insert(RelayProtocol::from_endpoint(endpoint)?)?;
    }
    for endpoint in std::iter::once(default).chain(additional.iter().map(String::as_str)) {
        validate_endpoint(endpoint, true)?;
        dial.validate_relay(endpoint)?;
        ensure_separate_endpoints(control, endpoint)?;
        if let Some(gateway) = gateway {
            ensure_separate_endpoints(gateway, endpoint)?;
        }
    }
    Ok(())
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

pub fn validate_enrollment_endpoint(endpoint: &str) -> Result<()> {
    let uri = endpoint_uri(endpoint)?;
    ensure!(
        uri.scheme_str() == Some("wss") && uri.port_u16() != Some(0),
        "设备报名入口需要 wss://主机[:端口]"
    );
    Ok(())
}

/// 业务入口可通过 WSS 或 HTTPS 双流访问
pub fn validate_gateway_endpoint(endpoint: &str) -> Result<()> {
    let uri = endpoint_uri(endpoint)?;
    ensure!(
        matches!(uri.scheme_str(), Some("wss" | "https")) && uri.port_u16() != Some(0),
        "业务入口需要 wss:// 或 https:// 主机[:端口]"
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

/// 角色通常使用独立监听，外部 Web 代理可按固定路径分发两个内层 TLS 入口
pub fn ensure_separate_endpoints(first: &str, second: &str) -> Result<()> {
    let first: Uri = first.parse()?;
    let second: Uri = second.parse()?;
    let same_host = first
        .host()
        .zip(second.host())
        .is_some_and(|(first, second)| {
            first
                .trim_end_matches('.')
                .eq_ignore_ascii_case(second.trim_end_matches('.'))
        });
    let shared_web = first.scheme_str() == Some("ws") && second.scheme_str() == Some("ws");
    ensure!(
        !same_host
            || first.port_u16().unwrap_or(443) != second.port_u16().unwrap_or(443)
            || shared_web,
        "角色需要独立端口或按路径分流的 WS 内层 TLS 入口"
    );
    Ok(())
}

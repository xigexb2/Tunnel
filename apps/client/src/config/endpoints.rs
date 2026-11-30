//! 原生角色入口的语法和分离校验

use anyhow::{Context, Result, bail, ensure};
use axum::http::Uri;

/// 控制入口使用 WSS，工作中继额外支持四种独立传输
pub fn validate_endpoint(endpoint: &str, relay: bool) -> Result<()> {
    let uri: Uri = endpoint.parse().context("入口地址格式无效")?;
    let Some((_, address)) = endpoint.split_once("://") else {
        bail!("入口必须包含传输协议和主机");
    };
    ensure!(
        !address.is_empty()
            && !address.contains(['/', '?', '#', '@'])
            && uri.host().is_some_and(|host| !host.is_empty())
            && match uri.scheme_str() {
                Some("wss") => uri.port_u16() != Some(0),
                Some("quic" | "kcp" | "tls" | "ws") if relay =>
                    uri.port_u16().is_some_and(|port| port != 0),
                _ => false,
            },
        "入口需要 wss://主机[:端口]，独立工作中继也支持 quic、kcp、tls 与 ws 协议和显式端口"
    );
    Ok(())
}

/// 业务入口可显式选择 HTTPS 双流，地址限制与 WSS 相同
pub fn validate_gateway_endpoint(endpoint: &str) -> Result<()> {
    if let Some(address) = endpoint.strip_prefix("https://") {
        validate_endpoint(&format!("wss://{address}"), false).context("HTTPS 双流业务入口地址无效")
    } else {
        validate_endpoint(endpoint, false)
    }
}

/// 角色须使用不同的监听地址，未写端口的 WSS 地址按 443 比较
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
    ensure!(
        !same_host || first.port_u16().unwrap_or(443) != second.port_u16().unwrap_or(443),
        "控制、工作中继与访问者必须使用独立入口"
    );
    Ok(())
}

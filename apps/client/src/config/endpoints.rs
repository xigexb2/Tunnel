//! 原生角色入口的语法和分离校验

use anyhow::{Context, Result, bail, ensure};
use axum::http::Uri;

/// 控制和访问者必须使用 WSS，工作中继还支持指定端口的 QUIC 与 KCP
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
                Some("quic" | "kcp") if relay => uri.port_u16().is_some_and(|port| port != 0),
                _ => false,
            },
        "入口需要 wss://主机[:端口]，或独立中继地址 quic://主机:端口、kcp://主机:端口"
    );
    Ok(())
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

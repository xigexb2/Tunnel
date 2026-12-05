//! 客户端工作目标使用明确的主机与端口，域名仅在提供端解析。

use anyhow::{Context, Result, ensure};
use std::net::SocketAddr;

/// 校验 IP 或 ASCII DNS 域名与非零端口，域名解析及目标授权留给提供端
pub fn validate_target_endpoint(authority: &str) -> Result<()> {
    if let Ok(address) = authority.parse::<SocketAddr>() {
        return super::validate_target(address);
    }
    let (host, port) = authority.rsplit_once(':').context("目标需要主机和端口")?;
    ensure!(
        !port.is_empty()
            && port.bytes().all(|byte| byte.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|port| port != 0),
        "目标端口须在 1–65535"
    );
    let name = host.strip_suffix('.').unwrap_or(host);
    ensure!(
        !name.is_empty()
            && name.len() <= 253
            && name.bytes().any(|byte| byte.is_ascii_alphabetic())
            && name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            }),
        "目标主机须为 IP 地址或有效 DNS 域名"
    );
    Ok(())
}

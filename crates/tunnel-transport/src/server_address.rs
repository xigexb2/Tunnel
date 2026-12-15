//! 解析原生客户端的服务器地址，各入口使用各自的默认端口。

use anyhow::{Context, Result, ensure};
use http::uri::Authority;
use rustls::pki_types::ServerName;
use std::net::Ipv6Addr;

/// 仅在主机后没有端口分隔符时补默认端口，拒绝空端口及越界值。
pub fn server_authority(address: &str, default_port: u16) -> Result<Authority> {
    let invalid = "服务器地址只能填写主机和可选端口";
    ensure!(!address.contains(['/', '?', '#', '@']), "{invalid}");
    let authority: Authority = address.parse().context(invalid)?;
    let host = authority.host();
    let name = host.trim_matches(['[', ']']);
    if host.starts_with('[') {
        name.parse::<Ipv6Addr>().context(invalid)?;
    }
    ServerName::try_from(name).context("服务器主机名或 IP 无效")?;

    let port = if address == host {
        default_port
    } else {
        let invalid_port = "服务器端口必须是 1 到 65535 的整数";
        let value = address
            .strip_prefix(host)
            .and_then(|suffix| suffix.strip_prefix(':'))
            .context(invalid_port)?;
        ensure!(value.bytes().all(|b| b.is_ascii_digit()), "{invalid_port}");
        let port = value.parse::<u16>().context(invalid_port)?;
        ensure!(port != 0, "{invalid_port}");
        port
    };
    format!("{host}:{port}").parse().context(invalid)
}

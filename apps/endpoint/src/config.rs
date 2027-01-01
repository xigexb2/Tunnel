//! Endpoint 入口配置。Endpoint 使用与客户端相同的 PQC 登记流程，但身份角色独立。

use anyhow::{Context, Result, ensure};
use clap::Parser;
use std::{net::IpAddr, path::PathBuf};
use tunnel_device_identity::{
    Config as IdentityConfig, DialConfig, IdentitySource, server_authority,
};
use tunnel_logging::LogArgs;
use tunnel_protocol::{DEFAULT_CONTROL_PORT, DEFAULT_WEB_PORT};

#[derive(Parser)]
#[command(name = "xigexb-endpoint", about = "xigexb-tunnel 流量入口节点")]
pub struct Args {
    #[command(flatten)]
    pub log: LogArgs,
    /// 服务端原生控制入口，例如 tls://edge.example.com:9651。
    #[arg(long, env = "TUNNEL_SERVER_ENDPOINT")]
    pub server_endpoint: String,
    /// Endpoint 登记密钥，只用于首次签发和身份恢复。
    #[arg(long, env = "TUNNEL_ENDPOINT_KEY")]
    pub endpoint_key: String,
    /// 部署时预置的 PQC 根 CA 证书。
    #[arg(long, env = "TUNNEL_ENDPOINT_ROOT")]
    pub root: PathBuf,
    /// Endpoint 身份和候选密钥的持久化目录。
    #[arg(long, env = "TUNNEL_ENDPOINT_DATA", default_value = "data/endpoint")]
    pub data_path: PathBuf,
    /// 控制连接心跳间隔，单位为秒。
    #[arg(long, default_value_t = tunnel_protocol::control_auth::HEARTBEAT_DEFAULT_SECS,
        value_parser = clap::value_parser!(u16).range(1..=i64::from(tunnel_protocol::control_auth::HEARTBEAT_MAX_SECS)))]
    pub heartbeat_secs: u16,
    /// 可选的出站源地址，便于多网卡 Endpoint 固定控制链路出口。
    #[arg(long)]
    pub source_ip: Option<IpAddr>,
    /// 仅验证启动材料，不建立控制连接。
    #[arg(long)]
    pub verify: bool,
}

impl Args {
    pub async fn identity_config(&self) -> Result<IdentityConfig> {
        let root = tokio::fs::read_to_string(&self.root)
            .await
            .with_context(|| format!("读取 Endpoint PQC 根 CA {}", self.root.display()))?;
        ensure!(
            !self.endpoint_key.trim().is_empty(),
            "Endpoint 登记密钥不能为空"
        );
        let endpoint = control_endpoint(&self.server_endpoint)?;
        let web_endpoint = web_endpoint(&endpoint)?;
        let dial = DialConfig {
            source_ip: self.source_ip,
            ..Default::default()
        };
        Ok(IdentityConfig {
            endpoint,
            web_endpoint,
            client_key: self.endpoint_key.clone(),
            source: IdentitySource::EnrollmentRoot(root),
            web_ca: None,
            directory: self.data_path.clone(),
            dial,
            control_heartbeat_secs: self.heartbeat_secs,
        })
    }
}

/// 规范化原生控制入口，保证控制拨号与服务端角色端口一致。
fn control_endpoint(input: &str) -> Result<String> {
    let (scheme, address) = input.split_once("://").unwrap_or(("tls", input));
    ensure!(
        matches!(scheme, "tls" | "tcp" | "ws" | "wss"),
        "Endpoint 控制入口支持 tls、tcp、ws 和 wss"
    );
    let authority =
        server_authority(address, DEFAULT_CONTROL_PORT).context("Endpoint 控制入口地址无效")?;
    Ok(format!("{scheme}://{authority}"))
}

/// 从已规范化的控制入口推导 PQC 设备签发使用的 HTTP/3 入口。
fn web_endpoint(control: &str) -> Result<String> {
    let (_, address) = control
        .split_once("://")
        .context("Endpoint 控制入口缺少协议")?;
    let control_authority =
        server_authority(address, DEFAULT_CONTROL_PORT).context("Endpoint 控制入口地址无效")?;
    let host = control_authority.host();
    let authority =
        server_authority(host, DEFAULT_WEB_PORT).context("Endpoint 领证入口地址无效")?;
    Ok(format!("https://{authority}"))
}

//! Endpoint 入口配置。Endpoint 使用与客户端相同的 PQC 登记流程，但身份角色独立。

use anyhow::{Context, Result, ensure};
use clap::Parser;
use std::{net::IpAddr, path::PathBuf};
use tunnel_client_runtime as forward;
use tunnel_device_identity::{
    Config as IdentityConfig, DialConfig, IdentitySource, normalize_web_endpoint, server_authority,
};
use tunnel_logging::LogArgs;
use tunnel_protocol::{DEFAULT_CONTROL_PORT, DEFAULT_RELAY_PORT, DEFAULT_WEB_PORT};

#[derive(Parser)]
#[command(name = "xigexb-endpoint", about = "xigexb-tunnel 流量入口节点")]
pub struct Args {
    #[command(flatten)]
    pub log: LogArgs,
    /// 服务端主入口，支持裸域名、主机:端口以及 tls、tcp、ws、wss、http、https 地址。
    #[arg(long, env = "TUNNEL_SERVER_ENDPOINT")]
    pub server_endpoint: String,
    /// Endpoint 登记密钥，只用于首次签发和身份恢复。
    #[arg(long, visible_alias = "client-key", env = "TUNNEL_ENDPOINT_KEY")]
    pub endpoint_key: String,
    /// 部署时预置的 PQC 根 CA 证书。
    #[arg(long, visible_alias = "ca-pem", env = "TUNNEL_ENDPOINT_ROOT")]
    pub root: PathBuf,
    /// 显式 HTTP/3 领证入口。未填写时从 server-endpoint 推导。
    #[arg(long = "web-endpoint", env = "TUNNEL_SERVER_WEB_ENDPOINT")]
    pub web_endpoint: Option<String>,
    /// 验证领证网关证书的可选 CA PEM。未填写时沿用 root。
    #[arg(long = "web-ca", env = "TUNNEL_ENDPOINT_WEB_CA")]
    pub web_ca: Option<PathBuf>,
    /// 可选的 MQTT 中继配置文件，格式与客户端 mqtt 配置一致。
    #[arg(long = "mqtt-config", env = "TUNNEL_ENDPOINT_MQTT_CONFIG")]
    pub mqtt_config: Option<PathBuf>,
    /// 显式业务访问网关，缺省使用控制主机与服务端下发的网关端口。
    #[arg(long, env = "TUNNEL_SERVER_GATEWAY_ENDPOINT")]
    pub gateway_endpoint: Option<String>,
    /// 显式服务端工作中继入口。未填写时从 server-endpoint 推断。
    #[arg(
        long = "relay-endpoint",
        visible_alias = "server-relay-endpoint",
        env = "TUNNEL_SERVER_RELAY_ENDPOINT"
    )]
    pub relay_endpoint: Option<String>,
    /// 显式备用工作中继入口，多个地址使用逗号分隔。
    #[arg(
        long = "relay-alternate-endpoint",
        visible_alias = "server-relay-alternate-endpoint",
        env = "TUNNEL_SERVER_RELAY_ENDPOINTS",
        value_delimiter = ','
    )]
    pub relay_endpoints: Vec<String>,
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

pub(crate) struct Gateway {
    host: String,
    explicit: Option<String>,
}

impl Gateway {
    pub(crate) fn resolve(&self, port: u16) -> Result<String> {
        if let Some(endpoint) = &self.explicit {
            return Ok(endpoint.clone());
        }
        let authority = server_authority(&self.host, port).context("Endpoint 业务网关地址无效")?;
        Ok(format!("wss://{authority}"))
    }
}

impl Args {
    pub(crate) fn gateway(&self) -> Result<Gateway> {
        let control = control_endpoint(&self.server_endpoint)?;
        let (_, address) = control.split_once("://").context("控制入口缺少协议")?;
        let host = server_authority(address, DEFAULT_CONTROL_PORT)?
            .host()
            .to_owned();
        let explicit = self
            .gateway_endpoint
            .as_deref()
            .map(|value| -> Result<String> {
                let (scheme, addr) = value.split_once("://").unwrap_or(("wss", value));
                let (scheme, port) = match scheme {
                    "wss" | "https" => ("wss", 443),
                    "ws" | "http" => ("ws", 80),
                    "tls" | "tcp" => ("wss", 9653),
                    _ => anyhow::bail!("业务访问网关协议无效"),
                };
                let authority = server_authority(addr, port).context("业务访问网关地址无效")?;
                Ok(format!("{scheme}://{authority}"))
            })
            .transpose()?;
        Ok(Gateway { host, explicit })
    }

    pub async fn identity_config(&self) -> Result<IdentityConfig> {
        let root = tokio::fs::read_to_string(&self.root)
            .await
            .with_context(|| format!("读取 Endpoint PQC 根 CA {}", self.root.display()))?;
        ensure!(
            !self.endpoint_key.trim().is_empty(),
            "Endpoint 登记密钥不能为空"
        );
        let endpoint = control_endpoint(&self.server_endpoint)?;
        let web_endpoint = match self.web_endpoint.as_deref() {
            Some(endpoint) => {
                normalize_web_endpoint(endpoint).context("Endpoint HTTP/3 入口无效")?
            }
            None => web_endpoint(&endpoint)?,
        };
        let web_ca = match &self.web_ca {
            Some(path) => Some(
                tokio::fs::read_to_string(path)
                    .await
                    .with_context(|| format!("读取 Endpoint HTTP/3 网关 CA {}", path.display()))?,
            ),
            None => None,
        };
        let dial = DialConfig {
            source_ip: self.source_ip,
            ..Default::default()
        };
        Ok(IdentityConfig {
            endpoint,
            web_endpoint,
            client_key: self.endpoint_key.clone(),
            source: IdentitySource::EnrollmentRoot(root),
            web_ca,
            directory: self.data_path.clone(),
            dial,
            control_heartbeat_secs: self.heartbeat_secs,
        })
    }

    /// 根据控制入口生成默认工作中继，Endpoint 无需重复填写服务端地址。
    pub fn relay_options(&self) -> Result<forward::RelayOptions> {
        let endpoint = match self.relay_endpoint.as_deref() {
            Some(endpoint) => normalize_relay_endpoint(endpoint, &self.server_endpoint)?,
            None => infer_relay_endpoint(&self.server_endpoint)?,
        };
        let additional_endpoints = self
            .relay_endpoints
            .iter()
            .map(|endpoint| normalize_relay_endpoint(endpoint, &self.server_endpoint))
            .collect::<Result<Vec<_>>>()?;
        Ok(forward::RelayOptions {
            endpoint,
            additional_endpoints,
            automatic_fallback: None,
            pool_size: 0,
            features: forward::RelayFeatures::default(),
            tuning: forward::RelayClientTuning::default(),
        })
    }

    /// 读取与客户端一致的 MQTT 中继配置，连接时仍使用 Endpoint 的 PQC 设备身份。
    pub async fn mqtt_options(&self) -> Result<Option<forward::MqttOptions>> {
        let Some(path) = &self.mqtt_config else {
            return Ok(None);
        };
        let mut options: forward::MqttOptions = tunnel_config::read(path)
            .with_context(|| format!("读取 Endpoint MQTT 配置 {}", path.display()))?;
        if let Some(parent) = path.parent() {
            options.resolve_paths(parent);
        }
        options.validate().context("Endpoint MQTT 配置无效")?;
        Ok(Some(options))
    }
}

/// 规范化原生控制入口，保证控制拨号与服务端角色端口一致。
fn control_endpoint(input: &str) -> Result<String> {
    let (scheme, address) = input.split_once("://").unwrap_or(("tls", input));
    let (scheme, default_port) = match scheme.to_ascii_lowercase().as_str() {
        "tls" | "tcp" => (scheme.to_ascii_lowercase(), DEFAULT_CONTROL_PORT),
        "ws" => ("ws".to_owned(), 80),
        "wss" => ("wss".to_owned(), 443),
        "http" => ("ws".to_owned(), 80),
        "https" => ("wss".to_owned(), 443),
        _ => {
            anyhow::bail!("Endpoint 控制入口支持 tls、tcp、ws、wss、http 和 https")
        }
    };
    let authority = server_authority(address, default_port).context("Endpoint 控制入口地址无效")?;
    Ok(format!("{scheme}://{authority}"))
}

/// 从服务端入口主机推导默认工作中继地址。
fn infer_relay_endpoint(input: &str) -> Result<String> {
    let (scheme, address) = input.split_once("://").unwrap_or(("tls", input));
    let scheme = match scheme.to_ascii_lowercase().as_str() {
        "ws" | "http" => "ws",
        "wss" | "https" => "wss",
        "tls" | "tcp" => "tls",
        _ => anyhow::bail!("Endpoint 服务端入口协议无效"),
    };
    let source =
        server_authority(address, DEFAULT_CONTROL_PORT).context("Endpoint 服务端入口地址无效")?;
    let authority = if matches!(scheme, "ws" | "wss") && has_explicit_port(address) {
        server_authority(address, DEFAULT_RELAY_PORT)
    } else {
        server_authority(source.host(), DEFAULT_RELAY_PORT)
    }
    .context("Endpoint 工作中继入口地址无效")?;
    Ok(format!("{scheme}://{authority}"))
}

/// 规范化显式中继地址。省略协议时沿用服务端主入口的 Web 或原生传输类型。
fn normalize_relay_endpoint(input: &str, server_endpoint: &str) -> Result<String> {
    let (scheme, address) = input.split_once("://").unwrap_or(("", input));
    let inferred = infer_scheme(server_endpoint);
    let (scheme, default_port) = match scheme.to_ascii_lowercase().as_str() {
        "" => (inferred, DEFAULT_RELAY_PORT),
        "tls" => ("tls", DEFAULT_RELAY_PORT),
        "tcp" => ("tls", DEFAULT_RELAY_PORT),
        "ws" | "http" => ("ws", 80),
        "wss" | "https" => ("wss", 443),
        "quic" => ("quic", DEFAULT_RELAY_PORT),
        "kcp" => ("kcp", DEFAULT_RELAY_PORT),
        _ => anyhow::bail!("Endpoint 工作中继支持 tls、tcp、ws、wss、http、https、quic 和 kcp"),
    };
    let authority =
        server_authority(address, default_port).context("Endpoint 工作中继入口地址无效")?;
    Ok(format!("{scheme}://{authority}"))
}

fn infer_scheme(input: &str) -> &'static str {
    match input
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
        .as_deref()
    {
        Some("ws" | "http") => "ws",
        Some("wss" | "https") => "wss",
        _ => "tls",
    }
}

fn has_explicit_port(address: &str) -> bool {
    if address.starts_with('[') {
        address.contains("]:")
    } else {
        address.rsplit_once(':').is_some()
    }
}

/// 从已规范化的控制入口推导 PQC 设备签发使用的 HTTP/3 入口。
fn web_endpoint(control: &str) -> Result<String> {
    let (scheme, address) = control
        .split_once("://")
        .context("Endpoint 控制入口缺少协议")?;
    let control_authority =
        server_authority(address, DEFAULT_CONTROL_PORT).context("Endpoint 控制入口地址无效")?;
    let host = control_authority.host();
    let port = match scheme {
        "wss" => control_authority.port_u16().unwrap_or(443),
        _ => DEFAULT_WEB_PORT,
    };
    let authority = server_authority(host, port).context("Endpoint 领证入口地址无效")?;
    Ok(format!("https://{authority}"))
}

#![forbid(unsafe_code)]

use tunnel_client_runtime as forward;
use tunnel_device_identity as identity;

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};
use tokio::sync::{mpsc, watch};
use tunnel_logging::LogArgs;

mod device_runtime;
mod dial_args;
#[path = "config/endpoints.rs"]
mod endpoints;
mod relay_args;

#[derive(Parser)]
#[command(about = "xigexb-tunnel 客户端")]
struct Cli {
    #[command(flatten)]
    log: LogArgs,
    #[arg(long)]
    endpoint: Option<String>,
    #[arg(long)]
    root: Option<PathBuf>,
    #[arg(long)]
    identity: Option<PathBuf>,
    /// 原生传输口令文件
    #[arg(long)]
    transport_token_file: Option<PathBuf>,
    /// 为出站服务器连接绑定指定的本地源 IP
    #[arg(long)]
    source_ip: Option<IpAddr>,
    /// 自定义 DNS 服务器，格式为 IP:端口
    #[arg(long)]
    dns_server: Option<SocketAddr>,
    /// WSS 上行代理地址，支持 HTTP CONNECT 或 SOCKS5
    #[arg(long, conflicts_with = "upstream_proxy_file")]
    upstream_proxy: Option<String>,
    /// 含用户认证的上行代理 URL 文件
    #[arg(long)]
    upstream_proxy_file: Option<PathBuf>,
    /// 未配置显式上行代理时读取进程的代理环境变量
    #[arg(long)]
    use_environment_proxy: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 启动设备，接收管理端下发的业务配置
    Run {
        /// 网关工作中继地址，可按网关实际支持的协议设置
        #[arg(long)]
        relay_endpoint: Option<String>,
        /// 额外工作中继地址，可按协议重复提供
        #[arg(long = "relay-alternate-endpoint", requires = "relay_endpoint")]
        relay_endpoints: Vec<String>,
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=i64::from(forward::MAX_RELAY_POOL_SIZE)))]
        relay_pool_size: u8,
        #[arg(long, requires = "relay_endpoint")]
        relay_multiplex: bool,
        #[arg(long, requires = "relay_endpoint")]
        relay_compression: bool,
        #[command(flatten)]
        relay_tuning: relay_args::ClientTuningArgs,
    },
    /// 使用一次性报名材料创建设备身份
    Enroll {
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long)]
        bootstrap_cert: PathBuf,
        #[arg(long)]
        bootstrap_key: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let log = cli
        .log
        .init("client.log", matches!(&cli.command, Command::Run { .. }))?;
    log.finish(execute(cli).await)
}

async fn execute(cli: Cli) -> Result<()> {
    let dial = dial_args::load(&cli).await?;
    let config = match (
        cli.endpoint,
        cli.root,
        cli.identity,
        cli.transport_token_file,
    ) {
        (Some(endpoint), Some(root), Some(directory), Some(token_file)) => {
            if matches!(&cli.command, Command::Enroll { .. }) {
                endpoints::validate_enrollment_endpoint(&endpoint)?;
            } else {
                endpoints::validate_endpoint(&endpoint, false)?;
            }
            identity::Config {
                endpoint,
                root: std::fs::read_to_string(root)?,
                directory,
                transport_token: identity::TransportToken::load(&token_file).await?,
                dial,
            }
        }
        _ => anyhow::bail!("请设置 --endpoint、--root、--identity 和 --transport-token-file"),
    };
    match cli.command {
        Command::Enroll {
            token_file,
            bootstrap_cert,
            bootstrap_key,
        } => {
            ensure!(
                !config.directory.join("current.json").exists(),
                "目录已有设备身份"
            );
            let token = std::fs::read_to_string(token_file)?;
            config
                .enroll(token.trim().to_owned(), &bootstrap_cert, &bootstrap_key)
                .await?;
            Ok(())
        }
        Command::Run {
            relay_endpoint,
            relay_endpoints,
            relay_pool_size,
            relay_multiplex,
            relay_compression,
            relay_tuning,
        } => {
            endpoints::validate_relay_endpoints(
                &config.dial,
                &config.endpoint,
                None,
                relay_endpoint.as_deref(),
                &relay_endpoints,
            )?;
            ensure!(
                relay_endpoint.is_some() || relay_pool_size == 0,
                "工作连接池需要配置中继地址"
            );
            let relay = relay_endpoint.map(|endpoint| forward::RelayOptions {
                endpoint,
                additional_endpoints: relay_endpoints,
                pool_size: relay_pool_size,
                tuning: relay_tuning.into(),
                features: forward::RelayFeatures {
                    multiplex: relay_multiplex,
                    compression: relay_compression,
                },
            });
            let (identity, observed_identity) = watch::channel(Arc::new(config.load()?));
            let (runtime, observed_runtime) = watch::channel(None);
            let (applied, acknowledgements) = mpsc::channel(16);
            let (logs, archive) = forward::DeviceLogCapture::open(config.directory.clone());
            let result = tokio::select! {
                result = device_runtime::serve(observed_runtime, applied, config.clone(), observed_identity) => result,
                result = forward::service(config, identity, relay, forward::DeviceExtensionsChannel {
                    config: runtime,
                    applied: acknowledgements,
                    logs,
                }) => result,
                result = tokio::signal::ctrl_c() => result.map_err(Into::into),
            };
            archive.finish().await;
            result
        }
    }
}

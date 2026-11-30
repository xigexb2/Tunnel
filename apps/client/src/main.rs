#![forbid(unsafe_code)]

use tunnel_client_runtime as forward;
use tunnel_device_identity as identity;

use anyhow::{Result, ensure};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use std::{
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};
use tokio::sync::{mpsc, watch};
use tunnel_logging::LogArgs;

mod config;
mod device_runtime;
mod dial_args;
#[path = "config/endpoints.rs"]
mod endpoints;
mod relay_args;

#[derive(Parser)]
#[command(about = "xigexb-tunnel 客户端")]
struct Cli {
    /// 客户端启动配置文件，支持相对路径 includes
    #[arg(long, global = true)]
    config: Option<PathBuf>,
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
    #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value_t = false)]
    use_environment_proxy: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 启动设备，接收管理端下发的业务配置
    Run(RelayConfig),
    /// 离线校验正式设备身份和中继启动参数
    Verify(RelayConfig),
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

#[derive(clap::Args)]
struct RelayConfig {
    /// 网关工作中继地址，可按网关实际支持的协议设置
    #[arg(long)]
    relay_endpoint: Option<String>,
    /// 额外工作中继地址，可按协议重复提供
    #[arg(long = "relay-alternate-endpoint")]
    relay_endpoints: Vec<String>,
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=i64::from(forward::MAX_RELAY_POOL_SIZE)))]
    relay_pool_size: u8,
    #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value_t = false)]
    relay_multiplex: bool,
    #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value_t = false)]
    relay_compression: bool,
    #[command(flatten)]
    relay_tuning: relay_args::ClientTuningArgs,
}

impl RelayConfig {
    fn resolve(self, config: &identity::Config) -> Result<Option<forward::RelayOptions>> {
        ensure!(
            self.relay_pool_size <= forward::MAX_RELAY_POOL_SIZE,
            "工作连接池不能超过 {} 条",
            forward::MAX_RELAY_POOL_SIZE
        );
        let tuning: forward::RelayClientTuning = self.relay_tuning.into();
        tuning.validate()?;
        endpoints::validate_relay_endpoints(
            &config.dial,
            &config.endpoint,
            None,
            self.relay_endpoint.as_deref(),
            &self.relay_endpoints,
        )?;
        ensure!(
            self.relay_endpoint.is_some()
                || (self.relay_pool_size == 0 && !self.relay_multiplex && !self.relay_compression),
            "中继连接池、复用和压缩需要配置中继地址"
        );
        Ok(self.relay_endpoint.map(|endpoint| forward::RelayOptions {
            endpoint,
            additional_endpoints: self.relay_endpoints,
            pool_size: self.relay_pool_size,
            tuning,
            features: forward::RelayFeatures {
                multiplex: self.relay_multiplex,
                compression: self.relay_compression,
            },
        }))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let matches = Cli::command().get_matches();
    let mut cli = Cli::from_arg_matches(&matches).unwrap_or_else(|error| error.exit());
    if let Some(file) = cli.config.take() {
        config::load(&file)?.apply(&mut cli, &matches)?;
    }
    let log = cli
        .log
        .init("client.log", matches!(&cli.command, Command::Run(_)))?;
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
        Command::Verify(relay) => {
            let relay = relay.resolve(&config)?;
            let identity = config.load()?;
            let mut output = io::stdout().lock();
            serde_json::to_writer(
                &mut output,
                &serde_json::json!({
                    "valid": true,
                    "identity_expires_at": identity.identity.expires_at,
                    "relay_configured": relay.is_some(),
                }),
            )?;
            writeln!(output)?;
            Ok(())
        }
        Command::Run(relay) => {
            let relay = relay.resolve(&config)?;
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
                result = shutdown() => result,
            };
            archive.finish().await;
            result
        }
    }
}

async fn shutdown() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result.map_err(Into::into),
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await.map_err(Into::into)
}

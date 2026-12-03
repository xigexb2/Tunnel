#![forbid(unsafe_code)]

use tunnel_client_runtime as forward;
use tunnel_device_identity as identity;

use anyhow::{Context, Result, ensure};
use clap::{ArgMatches, CommandFactory, FromArgMatches, Parser, Subcommand};
use std::{
    env::{self, VarError},
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};
use tunnel_client_runtime::operations::{ClientOperations, Operation};
use tunnel_logging::LogArgs;

mod config;
mod device_runtime;
mod dial_args;
#[path = "config/endpoints.rs"]
mod endpoints;
mod operation_runtime;
mod relay_args;

#[derive(Parser)]
#[command(about = "xigexb-tunnel 客户端")]
struct Cli {
    /// 客户端启动配置文件，默认读取当前目录的 client.yml。
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(flatten)]
    log: LogArgs,
    #[arg(long, env = "TUNNEL_CLIENT_ENDPOINT")]
    endpoint: Option<String>,
    /// 客户端主动控制心跳间隔，默认 10 秒。
    #[arg(long, default_value_t = tunnel_protocol::control_auth::HEARTBEAT_DEFAULT_SECS,
        value_parser = clap::value_parser!(u16).range(1..=i64::from(tunnel_protocol::control_auth::HEARTBEAT_MAX_SECS)))]
    control_heartbeat_secs: u16,
    #[arg(long)]
    root: Option<PathBuf>,
    #[arg(long)]
    identity: Option<PathBuf>,
    /// 客户端密钥文件，使用 TUNNEL_CLIENT_KEY 时优先读取环境变量
    #[arg(long, alias = "device-key-file")]
    client_key_file: Option<PathBuf>,
    /// 独立的客户端 key 签发地址，默认使用 WSS 控制地址
    #[arg(
        long,
        alias = "device-key-endpoint",
        env = "TUNNEL_CLIENT_KEY_ENDPOINT"
    )]
    client_key_endpoint: Option<String>,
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
    /// 查询本机设备进程和已确认的控制连接状态，输出 JSON
    Status,
    /// 重读连接配置，切换控制连接时结束存量业务连接
    Reload,
    /// 停止设备进程，完成本地资源回收后返回
    Stop,
}

#[derive(clap::Args)]
struct RelayConfig {
    /// 网关工作中继地址，可按网关实际支持的协议设置
    #[arg(long, env = "TUNNEL_CLIENT_RELAY_ENDPOINT")]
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
    let cli = resolve_cli(&matches)?;
    if let Some(operation) = cli.command.local_operation() {
        let client = ClientOperations::new(cli.identity_directory());
        let status = tokio::task::spawn_blocking(move || match operation {
            Operation::Status => client.status(),
            Operation::Reload => client.reload(),
            Operation::Stop => client.stop(),
        })
        .await??;
        return write_json(&status);
    }
    let log = cli
        .log
        .init("client.log", matches!(&cli.command, Command::Run(_)))?;
    log.finish(execute(cli, &matches).await)
}

fn resolve_cli(matches: &ArgMatches) -> Result<Cli> {
    let mut cli = Cli::from_arg_matches(matches)?;
    // 显式身份目录允许在默认启动文件内容无效时操作已有进程。
    if cli.command.local_operation().is_some() && cli.identity.is_some() && cli.config.is_none() {
        return Ok(cli);
    }
    if let Some(file) = tunnel_config::select(cli.config.take(), "client.yml")? {
        config::load(&file)?.apply(&mut cli, matches)?;
        if cli.identity.is_none() {
            let file = file.canonicalize().context("定位客户端启动配置文件")?;
            cli.identity = Some(file.with_file_name("identity"));
        }
    }
    Ok(cli)
}

impl Command {
    fn local_operation(&self) -> Option<Operation> {
        match self {
            Self::Status => Some(Operation::Status),
            Self::Reload => Some(Operation::Reload),
            Self::Stop => Some(Operation::Stop),
            _ => None,
        }
    }
}

impl Cli {
    fn identity_directory(&self) -> PathBuf {
        self.identity
            .clone()
            .unwrap_or_else(|| PathBuf::from("identity"))
    }

    async fn device_config(&self) -> Result<identity::Config> {
        let (Some(endpoint), Some(root)) = (&self.endpoint, &self.root) else {
            anyhow::bail!("请设置服务端地址和根 CA 证书");
        };
        let client_key = match env::var("TUNNEL_CLIENT_KEY") {
            Ok(value) => identity::ClientKeySource::Environment(value),
            Err(VarError::NotPresent) => identity::ClientKeySource::File(
                self.client_key_file
                    .clone()
                    .context("请设置 TUNNEL_CLIENT_KEY 或客户端密钥文件")?,
            ),
            Err(VarError::NotUnicode(_)) => anyhow::bail!("TUNNEL_CLIENT_KEY 须使用 UTF-8"),
        };
        endpoints::validate_endpoint(endpoint, false)?;
        let client_key_endpoint = self.client_key_endpoint.as_ref().unwrap_or(endpoint);
        endpoints::validate_client_key_endpoint(client_key_endpoint)?;
        Ok(identity::Config {
            endpoint: endpoint.clone(),
            client_key_endpoint: client_key_endpoint.clone(),
            client_key,
            root: tokio::fs::read_to_string(root).await?,
            directory: self.identity_directory(),
            dial: dial_args::load(self).await?,
            control_heartbeat_secs: self.control_heartbeat_secs,
        })
    }
}

fn write_json(value: &impl serde::Serialize) -> Result<()> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, value)?;
    writeln!(output)?;
    Ok(())
}

async fn execute(cli: Cli, matches: &ArgMatches) -> Result<()> {
    let config = cli.device_config().await?;
    match cli.command {
        Command::Verify(relay) => {
            let relay = relay.resolve(&config)?;
            let identity = config.verify().await?;
            if let Some(active) = &identity {
                forward::validate_relay(active, relay.as_ref())?;
            }
            write_json(&serde_json::json!({
                "valid": true,
                "identity_expires_at": identity.map(|active| active.identity.expires_at),
                "relay_configured": relay.is_some(),
                "control_heartbeat_secs": config.control_heartbeat_secs,
            }))
        }
        Command::Run(relay) => {
            let settings = operation_runtime::Settings::load(config, relay, true).await?;
            operation_runtime::run(settings, matches, &cli.log).await
        }
        Command::Status | Command::Reload | Command::Stop => anyhow::bail!("缺少本机运维入口"),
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

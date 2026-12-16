//! Tunnel 客户端入口，负责合并配置、初始化日志并分派身份与运行命令

#![forbid(unsafe_code)]

use tunnel_client_runtime as forward;
use tunnel_device_identity as identity;

use anyhow::{Context, Result, ensure};
use clap::{ArgMatches, FromArgMatches, Parser, Subcommand};
use std::{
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
    /// 客户端启动配置文件，优先读取当前目录的 app.yml，其次读取 client.yml。
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(flatten)]
    log: LogArgs,
    /// 原生控制地址，例如 tls://gateway.example.com，省略端口时使用 9651。
    #[arg(long, env = "TUNNEL_CLIENT_ENDPOINT")]
    endpoint: Option<String>,
    #[arg(skip)]
    mqtt: Option<forward::MqttOptions>,
    /// 客户端主动控制心跳间隔，默认 10 秒。
    #[arg(long, default_value_t = tunnel_protocol::control_auth::HEARTBEAT_DEFAULT_SECS,
        value_parser = clap::value_parser!(u16).range(1..=i64::from(tunnel_protocol::control_auth::HEARTBEAT_MAX_SECS)))]
    control_heartbeat_secs: u16,
    /// 原生客户端首次签发使用的 PQC 根 CA PEM 证书。
    #[arg(long)]
    root: Option<PathBuf>,
    /// 从管理台下载的客户端 PEM 证书链。
    #[arg(long, env = "TUNNEL_CLIENT_CERTIFICATE")]
    certificate: Option<PathBuf>,
    /// 客户端 PEM 私钥。
    #[arg(long)]
    certificate_key: Option<PathBuf>,
    /// Tunnel CA 的 PEM 证书。
    #[arg(long)]
    tunnel_ca: Option<PathBuf>,
    /// 验证 HTTP/3 网关证书的可选 CA，默认沿用部署根或 Tunnel CA。
    #[arg(long, env = "TUNNEL_CLIENT_WEB_CA")]
    web_ca: Option<PathBuf>,
    /// 本机数据目录，默认使用程序同级的 data。
    #[arg(long, env = "TUNNEL_DATA_PATH", value_name = "DIR")]
    data_path: Option<PathBuf>,
    /// 申请设备证书和更新传输口令使用的客户端密钥。
    #[arg(long, env = "TUNNEL_CLIENT_KEY")]
    client_key: Option<String>,
    /// 网关直连 HTTP/3 的 HTTPS 领证地址，省略端口时使用 9650/UDP。
    #[arg(long, env = "TUNNEL_CLIENT_WEB_ENDPOINT")]
    web_endpoint: Option<String>,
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
    /// 工作中继地址，省略端口时 KCP 使用 9654，其他协议使用 9652。
    #[arg(long, env = "TUNNEL_CLIENT_RELAY_ENDPOINT")]
    relay_endpoint: Option<String>,
    /// 额外工作中继地址，可按协议重复提供，默认端口规则与主中继相同。
    #[arg(
        long = "relay-alternate-endpoint",
        env = "TUNNEL_CLIENT_RELAY_ENDPOINTS",
        value_delimiter = ','
    )]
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
    fn resolve(
        self,
        config: &identity::Config,
        mqtt: bool,
    ) -> Result<Option<forward::RelayOptions>> {
        if mqtt {
            ensure!(
                self.relay_endpoint.is_none()
                    && self.relay_endpoints.is_empty()
                    && self.relay_pool_size == 0
                    && !self.relay_multiplex
                    && !self.relay_compression,
                "MQTT 接入不能同时配置直连中继"
            );
            return Ok(None);
        }
        ensure!(
            self.relay_pool_size <= forward::MAX_RELAY_POOL_SIZE,
            "工作连接池不能超过 {} 条",
            forward::MAX_RELAY_POOL_SIZE
        );
        let tuning: forward::RelayClientTuning = self.relay_tuning.into();
        tuning.validate()?;
        let relay_endpoints = endpoints::resolve_relay_endpoints(
            &config.dial,
            &config.endpoint,
            None,
            self.relay_endpoint,
            self.relay_endpoints,
        )?;
        ensure!(
            relay_endpoints.is_some()
                || (self.relay_pool_size == 0 && !self.relay_multiplex && !self.relay_compression),
            "中继连接池、复用和压缩需要配置中继地址"
        );
        Ok(relay_endpoints.map(|endpoints| forward::RelayOptions {
            endpoint: endpoints.primary,
            additional_endpoints: endpoints.additional,
            automatic_fallback: endpoints.automatic_fallback,
            pool_size: self.relay_pool_size,
            tuning,
            features: forward::RelayFeatures {
                multiplex: self.relay_multiplex,
                compression: self.relay_compression,
            },
        }))
    }
}

/// 解析设备运行和本机运维命令，并在退出前封存进程日志
#[tokio::main]
async fn main() -> Result<()> {
    let matches = config::command().get_matches();
    let cli = resolve_cli(&matches)?;
    let data_path = cli.data_directory()?;
    if let Some(operation) = cli.command.local_operation() {
        let client = ClientOperations::new(data_path);
        let status = tokio::task::spawn_blocking(move || match operation {
            Operation::Status => client.status(),
            Operation::Reload => client.reload(),
            Operation::Stop => client.stop(),
        })
        .await??;
        return write_json(&status);
    }
    let long_running = matches!(&cli.command, Command::Run(_));
    let default_log_path = tunnel_config::default_log_path(&data_path);
    let log_path = cli.log.path(&default_log_path).to_owned();
    let log = cli.log.init_best_effort(
        if long_running {
            "client.log"
        } else {
            "client-verify.log"
        },
        long_running,
        long_running.then_some(&default_log_path),
        |directory| Ok(directory.to_owned()),
    )?;
    log.finish(execute(cli, &matches, data_path, log_path).await)
}

fn resolve_cli(matches: &ArgMatches) -> Result<Cli> {
    let mut cli = Cli::from_arg_matches(matches)?;
    // 显式数据目录允许在默认启动文件内容无效时操作已有进程。
    if cli.command.local_operation().is_some() && cli.data_path.is_some() && cli.config.is_none() {
        return Ok(cli);
    }
    if let Some(file) = tunnel_config::select_startup(cli.config.take(), "client.yml")? {
        config::load(&file)?.apply(&mut cli, matches)?;
    }
    config::select_identity_source(&mut cli, matches);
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
    fn data_directory(&self) -> Result<PathBuf> {
        match &self.data_path {
            Some(path) => Ok(path.clone()),
            None => tunnel_config::default_data_path().context("定位客户端默认数据目录"),
        }
    }

    async fn device_config(&self, directory: PathBuf) -> Result<identity::Config> {
        let source = match &self.root {
            Some(root) => {
                let pem = tokio::fs::read_to_string(root)
                    .await
                    .context("读取原生客户端首次签发使用的 PQC 根 CA")?;
                identity::IdentitySource::EnrollmentRoot(pem)
            }
            None => identity::IdentitySource::Deployment(identity::DeploymentFiles {
                certificate: self.certificate.clone(),
                certificate_key: self.certificate_key.clone(),
                tunnel_ca: self.tunnel_ca.clone(),
            }),
        };
        if let Some(mqtt) = &self.mqtt {
            mqtt.validate()?;
            ensure!(
                matches!(source, identity::IdentitySource::Deployment(_)),
                "MQTT 接入要求客户端 PEM 部署文件"
            );
            return Ok(identity::Config {
                endpoint: String::new(),
                web_endpoint: String::new(),
                client_key: String::new(),
                source,
                web_ca: None,
                directory,
                dial: Default::default(),
                control_heartbeat_secs: self.control_heartbeat_secs,
            });
        }
        let endpoint =
            endpoints::control_endpoint(self.endpoint.as_deref().context("请设置服务端地址")?)?;
        let client_key = self.client_key.clone().context("请设置客户端密钥")?;
        let web_endpoint = self
            .web_endpoint
            .as_ref()
            .context("请通过 --web-endpoint、TUNNEL_CLIENT_WEB_ENDPOINT 或配置文件的 web_endpoint 设置网关 HTTP/3 领证地址，默认使用 9650/UDP")?;
        let web_endpoint = identity::normalize_web_endpoint(web_endpoint)?;
        let web_ca = match &self.web_ca {
            Some(path) => Some(
                tokio::fs::read_to_string(path)
                    .await
                    .context("读取 HTTP/3 网关证书的 CA")?,
            ),
            None => None,
        };
        Ok(identity::Config {
            endpoint,
            web_endpoint,
            client_key,
            source,
            web_ca,
            directory,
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

async fn execute(
    cli: Cli,
    matches: &ArgMatches,
    data_path: PathBuf,
    log_path: PathBuf,
) -> Result<()> {
    let config = cli.device_config(data_path).await?;
    match cli.command {
        Command::Verify(relay) => {
            let mqtt = cli.mqtt.is_some();
            let relay = relay.resolve(&config, mqtt)?;
            let identity = if mqtt {
                config.verify_mqtt_identity()?
            } else {
                config.verify().await?
            };
            if let Some(active) = &identity {
                forward::validate_relay(active, relay.as_ref())?;
            }
            write_json(&serde_json::json!({
                "valid": true,
                "identity_expires_at": identity.map(|active| active.identity.expires_at),
                "relay_configured": mqtt || relay.is_some(),
                "control_heartbeat_secs": config.control_heartbeat_secs,
            }))
        }
        Command::Run(relay) => {
            operation_runtime::run(config, relay, cli.mqtt, log_path, matches, &cli.log).await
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

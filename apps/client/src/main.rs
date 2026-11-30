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
use tokio::sync::watch;
use tunnel_logging::LogArgs;
use tunnel_protocol as protocol;

mod config;
mod configured;
mod dial_args;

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
    /// 运行一个配置文件中的多个访问者与提供端目标
    Run {
        #[arg(short, long)]
        config: PathBuf,
        #[arg(long, requires = "admin_token_file")]
        admin: Option<SocketAddr>,
        #[arg(long, requires = "admin")]
        admin_token_file: Option<PathBuf>,
    },
    /// 检查配置文件及包含项
    Verify {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// 让正在运行的本地客户端重新读取配置
    Reload {
        #[arg(long)]
        admin: SocketAddr,
        #[arg(long)]
        admin_token_file: PathBuf,
    },
    /// 查询本地客户端当前版本、访问者及控制会话状态
    Status {
        #[arg(long)]
        admin: SocketAddr,
        #[arg(long)]
        admin_token_file: PathBuf,
    },
    /// 通过本地管理入口停止客户端
    Stop {
        #[arg(long)]
        admin: SocketAddr,
        #[arg(long)]
        admin_token_file: PathBuf,
    },
    /// 使用一次性文件注册并保存设备身份
    Enroll {
        #[arg(long)]
        token_file: PathBuf,
        /// 独立报名 CA 签发的客户端证书链
        #[arg(long)]
        bootstrap_cert: PathBuf,
        /// 报名证书对应的私钥
        #[arg(long)]
        bootstrap_key: PathBuf,
    },
    /// 转发到明示允许的内网目标
    Provider {
        #[arg(long, required = true)]
        allow: Vec<SocketAddr>,
        /// 独立中继地址，支持 WSS、QUIC、KCP、TCP/TLS 或 WS 内层 TLS
        #[arg(long)]
        relay_endpoint: String,
        /// 同一提供端额外支持的工作中继地址，可重复传入
        #[arg(long = "relay-alternate-endpoint")]
        relay_endpoints: Vec<String>,
        /// 提前认证的空闲工作连接数，0 关闭连接池
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=i64::from(forward::MAX_RELAY_POOL_SIZE)))]
        relay_pool_size: u8,
        /// 对支持的工作中继启用独立工作流复用
        #[arg(long)]
        relay_multiplex: bool,
        /// 对业务数据启用协商压缩
        #[arg(long)]
        relay_compression: bool,
    },
    /// 将本地应用转发到一条业务路径
    Visit {
        #[arg(long)]
        path: String,
        #[arg(long)]
        listen: SocketAddr,
        #[arg(long, value_enum)]
        protocol: config::VisitorProtocol,
        /// STCP、SUDP 或 XTCP 访问密钥文件
        #[arg(long)]
        secret_file: Option<PathBuf>,
        /// XTCP 协商未建立时使用的独立 STCP 路径
        #[arg(long, requires = "fallback_secret_file")]
        fallback_path: Option<String>,
        /// 备用 STCP 映射的访问密钥文件
        #[arg(long, requires = "fallback_path")]
        fallback_secret_file: Option<PathBuf>,
        /// 使用备用路径前等待直连的时间，单位毫秒
        #[arg(long, requires = "fallback_path")]
        fallback_timeout_ms: Option<u64>,
        /// 独立业务入口的 WSS 地址
        #[arg(long)]
        gateway_endpoint: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let log = cli.log.init(
        "client.log",
        matches!(
            &cli.command,
            Command::Run { .. } | Command::Provider { .. } | Command::Visit { .. }
        ),
    )?;
    log.finish(execute(cli).await)
}

async fn execute(cli: Cli) -> Result<()> {
    match &cli.command {
        Command::Run {
            config,
            admin,
            admin_token_file,
        } => {
            verify_file_mode(&cli)?;
            return configured::run(config.clone(), *admin, admin_token_file.clone()).await;
        }
        Command::Verify { config: file } => {
            verify_file_mode(&cli)?;
            let snapshot = config::read(file).await?;
            println!(
                "配置有效，{} 个目标，{} 个访问者",
                snapshot.allow.len(),
                snapshot.visitors.len()
            );
            return Ok(());
        }
        Command::Reload {
            admin,
            admin_token_file,
        } => {
            verify_file_mode(&cli)?;
            let result =
                configured::call(*admin, admin_token_file, "POST", "/api/v1/config/reload").await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
            return Ok(());
        }
        Command::Status {
            admin,
            admin_token_file,
        } => {
            verify_file_mode(&cli)?;
            let result =
                configured::call(*admin, admin_token_file, "GET", "/api/v1/status").await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
            return Ok(());
        }
        Command::Stop {
            admin,
            admin_token_file,
        } => {
            verify_file_mode(&cli)?;
            let result = configured::call(*admin, admin_token_file, "POST", "/api/v1/stop").await?;
            println!("{}", serde_json::to_string_pretty(&result)?);
            return Ok(());
        }
        _ => {}
    }

    let dial = dial_args::load(&cli).await?;
    let config = match (
        cli.endpoint,
        cli.root,
        cli.identity,
        cli.transport_token_file,
    ) {
        (Some(endpoint), Some(root), Some(directory), Some(token_file)) => {
            if matches!(&cli.command, Command::Enroll { .. }) {
                config::validate_enrollment_endpoint(&endpoint)?;
            } else {
                config::validate_endpoint(&endpoint, false)?;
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
            tracing::info!("设备已注册");
            Ok(())
        }
        Command::Provider {
            allow,
            relay_endpoint,
            relay_endpoints,
            relay_pool_size,
            relay_multiplex,
            relay_compression,
        } => {
            config::validate_relay_endpoints(
                &config.dial,
                &config.endpoint,
                None,
                Some(&relay_endpoint),
                &relay_endpoints,
            )?;
            for target in &allow {
                protocol::validate_target(*target)?;
            }
            let (tx, _rx) = watch::channel(Arc::new(config.load()?));
            tokio::select! {
                result = forward::service(config, tx, allow, Some(forward::RelayOptions {
                    endpoint: relay_endpoint,
                    additional_endpoints: relay_endpoints,
                    pool_size: relay_pool_size,
                    features: forward::RelayFeatures {
                        multiplex: relay_multiplex,
                        compression: relay_compression,
                    },
                })) => result,
                result = tokio::signal::ctrl_c() => Ok(result?),
            }
        }
        Command::Visit {
            path,
            listen,
            protocol: transport,
            secret_file,
            fallback_path,
            fallback_secret_file,
            fallback_timeout_ms,
            gateway_endpoint,
        } => {
            protocol::validate_path(&path)?;
            ensure!(listen.ip().is_loopback(), "访问代理仅允许绑定本机回环地址");
            let (tx, rx) = watch::channel(Arc::new(config.load()?));
            let mut business = config.clone();
            config::validate_gateway_endpoint(&gateway_endpoint)?;
            config::ensure_separate_endpoints(&config.endpoint, &gateway_endpoint)?;
            business.endpoint = gateway_endpoint;
            let kind = transport.transport();
            let fallback = fallback_path
                .zip(fallback_secret_file)
                .map(|(path, secret_file)| config::VisitorFallbackInput {
                    path,
                    secret_file,
                    direct_timeout_ms: fallback_timeout_ms,
                });
            let route = transport
                .route(path, secret_file.as_deref(), fallback.as_ref())
                .await?;
            tokio::select! {
                result = forward::service(config, tx, Vec::new(), None) => result,
                result = forward::visit(business, rx, listen, route, kind) => result,
                result = tokio::signal::ctrl_c() => Ok(result?),
            }
        }
        _ => unreachable!("配置子命令已处理"),
    }
}

fn verify_file_mode(cli: &Cli) -> Result<()> {
    ensure!(
        cli.endpoint.is_none()
            && cli.root.is_none()
            && cli.identity.is_none()
            && cli.transport_token_file.is_none()
            && cli.source_ip.is_none()
            && cli.dns_server.is_none()
            && cli.upstream_proxy.is_none()
            && cli.upstream_proxy_file.is_none()
            && !cli.use_environment_proxy,
        "配置模式请从配置文件设置设备身份、入口与拨号策略"
    );
    Ok(())
}

#![forbid(unsafe_code)]

use tunnel_client_runtime as forward;
use tunnel_device_identity as identity;

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::sync::watch;
use tunnel_protocol as protocol;

mod config;
mod configured;
mod frp_import;

#[derive(Parser)]
#[command(about = "xigexb-tunnel 客户端")]
struct Cli {
    #[arg(long)]
    endpoint: Option<String>,
    #[arg(long)]
    root: Option<PathBuf>,
    #[arg(long)]
    identity: Option<PathBuf>,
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
    /// 从 FRP TOML 生成客户端配置和原生端口映射清单
    ImportFrp(frp_import::Import),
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
    /// 使用一次性文件注册并保存设备身份
    Enroll {
        #[arg(long)]
        token_file: PathBuf,
    },
    /// 转发到明示允许的内网目标
    Provider {
        #[arg(long, required = true)]
        allow: Vec<SocketAddr>,
        /// 独立中继地址，支持 WSS、QUIC 或 KCP
        #[arg(long)]
        relay_endpoint: Option<String>,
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
        /// 独立业务入口的 WSS 地址
        #[arg(long)]
        gateway_endpoint: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let log_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info".into())
        // KCP 会话日志可能记录完整数据报，入口错误由本项目记录。
        .add_directive("tokio_kcp::session=off".parse()?);
    tracing_subscriber::fmt().with_env_filter(log_filter).init();
    let cli = Cli::parse();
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
        Command::ImportFrp(input) => {
            verify_file_mode(&cli)?;
            return frp_import::run(input).await;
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
        _ => {}
    }

    let config = match (cli.endpoint, cli.root, cli.identity) {
        (Some(endpoint), Some(root), Some(directory)) => {
            config::validate_endpoint(&endpoint, false)?;
            identity::Config {
                endpoint,
                root: std::fs::read_to_string(root)?,
                directory,
            }
        }
        _ => anyhow::bail!("请设置 --endpoint、--root 和 --identity"),
    };
    match cli.command {
        Command::Enroll { token_file } => {
            ensure!(
                !config.directory.join("current.json").exists(),
                "目录已有设备身份"
            );
            let token = std::fs::read_to_string(token_file)?;
            config.issue(None, Some(token.trim().to_owned())).await?;
            tracing::info!("设备已注册");
            Ok(())
        }
        Command::Provider {
            allow,
            relay_endpoint,
        } => {
            let relay_endpoint = relay_endpoint.unwrap_or_else(|| config.endpoint.clone());
            config::validate_endpoint(&relay_endpoint, true)?;
            for target in &allow {
                protocol::validate_target(*target)?;
            }
            let (tx, _rx) = watch::channel(Arc::new(config.load()?));
            tokio::select! {
                result = forward::service(config, tx, allow, relay_endpoint) => result,
                result = tokio::signal::ctrl_c() => Ok(result?),
            }
        }
        Command::Visit {
            path,
            listen,
            protocol: transport,
            secret_file,
            gateway_endpoint,
        } => {
            protocol::validate_path(&path)?;
            ensure!(listen.ip().is_loopback(), "访问代理仅允许绑定本机回环地址");
            let (tx, rx) = watch::channel(Arc::new(config.load()?));
            let mut business = config.clone();
            if let Some(endpoint) = gateway_endpoint {
                config::validate_endpoint(&endpoint, false)?;
                business.endpoint = endpoint;
            }
            let relay_endpoint = config.endpoint.clone();
            let kind = transport.transport();
            let route = transport.route(path, secret_file.as_deref()).await?;
            tokio::select! {
                result = forward::service(config, tx, Vec::new(), relay_endpoint) => result,
                result = forward::visit(business, rx, listen, route, kind) => result,
                result = tokio::signal::ctrl_c() => Ok(result?),
            }
        }
        _ => unreachable!("配置子命令已处理"),
    }
}

fn verify_file_mode(cli: &Cli) -> Result<()> {
    ensure!(
        cli.endpoint.is_none() && cli.root.is_none() && cli.identity.is_none(),
        "配置模式请从配置文件设置设备身份与入口"
    );
    Ok(())
}

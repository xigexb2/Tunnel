#![forbid(unsafe_code)]

use tunnel_gateway as gateway;
use tunnel_management as admin;
use tunnel_session as state;
use tunnel_storage::Database;

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::{
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch};
use tunnel_pki as pki;

#[derive(Parser)]
#[command(about = "xigexb-tunnel 服务端")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 初始化在线签发目录与离线根目录
    InitPki {
        #[arg(long)]
        pki: PathBuf,
        #[arg(long)]
        offline_root: PathBuf,
    },
    /// 通过交互输入初始化本机管理员
    InitAdmin {
        #[command(flatten)]
        database: DatabaseArgs,
        #[arg(long)]
        password_file: Option<PathBuf>,
    },
    /// 启动服务端和本机管理后台
    Run(Box<RunArgs>),
}

#[derive(Args)]
struct RunArgs {
    #[command(flatten)]
    database: DatabaseArgs,
    #[arg(long)]
    pki: PathBuf,
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    #[arg(long, default_value = "127.0.0.1:8989")]
    gateway: SocketAddr,
    /// 独立控制入口，与独立中继入口一起启用
    #[arg(long, requires = "relay")]
    control: Option<SocketAddr>,
    /// 独立的提供端工作连接入口
    #[arg(long, requires = "control")]
    relay: Option<SocketAddr>,
    /// 独立 QUIC 工作连接监听地址
    #[arg(long)]
    quic_relay: Option<SocketAddr>,
    /// 独立 KCP 工作连接监听地址
    #[arg(long)]
    kcp_relay: Option<SocketAddr>,
    /// 可选的 XTCP UDP 探测入口
    #[arg(long)]
    p2p_probe: Option<SocketAddr>,
    /// 客户端可访问的探测地址，通配监听必须显式指定
    #[arg(long, requires = "p2p_probe")]
    p2p_advertise: Option<SocketAddr>,
    /// HTTP 域名代理监听地址
    #[arg(long)]
    http_proxy: Option<SocketAddr>,
    /// 按 SNI 路由的 HTTPS 透传监听地址
    #[arg(long)]
    https_proxy: Option<SocketAddr>,
    /// HTTP CONNECT 代理监听地址
    #[arg(long)]
    tcpmux_proxy: Option<SocketAddr>,
    /// HTTPS 终止监听地址，解密后使用 HTTP 域名路由
    #[arg(long, requires = "https_identity_pem")]
    https_terminate: Option<SocketAddr>,
    /// 包含业务证书链和私钥的 PEM 文件，使用完整文件原子替换
    #[arg(long, requires = "https_terminate")]
    https_identity_pem: Option<PathBuf>,
    /// 启用原生业务端口并指定监听地址
    #[arg(long)]
    native_bind: Option<IpAddr>,
    /// 允许原生业务监听的端口，支持以逗号分隔多个端口或范围
    #[arg(long, requires = "native_bind", value_delimiter = ',', value_parser = parse_native_ports)]
    native_ports: Vec<RangeInclusive<u16>>,
    /// 单个提供端可同时启用的原生端口映射数，0 表示不设设备级上限
    #[arg(long, requires = "native_bind")]
    native_max_ports_per_provider: Option<usize>,
    #[arg(long, default_value = "127.0.0.1:8443")]
    admin: SocketAddr,
    #[arg(long, default_value = "web/console/dist")]
    web: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    let log_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info".into())
        // KCP 会话日志可能记录完整数据报，入口错误由本项目记录。
        .add_directive("tokio_kcp::session=off".parse()?);
    tracing_subscriber::fmt().with_env_filter(log_filter).init();
    match Cli::parse().command {
        Command::InitPki { pki, offline_root } => pki::initialize(&pki, &offline_root),
        Command::InitAdmin {
            database,
            password_file,
        } => {
            let password = match password_file {
                Some(path) => std::fs::read_to_string(path)?
                    .trim_end_matches(['\n', '\r'])
                    .to_owned(),
                None => {
                    let password = rpassword::prompt_password("管理员密码：")?;
                    let confirm = rpassword::prompt_password("再次输入密码：")?;
                    ensure!(password == confirm, "两次输入的密码不一致");
                    password
                }
            };
            let hash = admin::hash(&password)?;
            let db = database.open().await?;
            db.init_password(&hash)
                .await
                .context("管理员已存在或初始化失败")?;
            Ok(())
        }
        Command::Run(args) => {
            let RunArgs {
                database,
                pki,
                host,
                gateway: gateway_addr,
                control,
                relay,
                quic_relay,
                kcp_relay,
                p2p_probe,
                p2p_advertise,
                http_proxy,
                https_proxy,
                tcpmux_proxy,
                https_terminate,
                https_identity_pem,
                native_bind,
                native_ports,
                native_max_ports_per_provider,
                admin: admin_addr,
                web,
            } = *args;
            ensure!(admin_addr.ip().is_loopback(), "管理后台只能绑定回环地址");
            let listener = TcpListener::bind(gateway_addr)
                .await
                .context("绑定业务入口")?;
            let split = match (control, relay) {
                (Some(control), Some(relay)) => Some((
                    TcpListener::bind(control).await.context("绑定控制入口")?,
                    TcpListener::bind(relay).await.context("绑定中继入口")?,
                )),
                (None, None) => None,
                _ => anyhow::bail!("必须同时配置控制入口和中继入口"),
            };
            let management = TcpListener::bind(admin_addr)
                .await
                .context("绑定管理入口")?;
            let public = gateway::PublicListeners::bind(
                http_proxy,
                https_proxy,
                tcpmux_proxy,
                https_terminate.zip(https_identity_pem),
            )
            .await?;
            let public_endpoints = public.endpoints;
            let gateway_identity = database.data.join("gateway");
            let db = database.open().await?;
            let default_hash = tokio::task::spawn_blocking(admin::default_password_hash).await??;
            db.bootstrap_admin(&default_hash).await?;
            let notification_cipher =
                tunnel_storage::notifications::NotificationCipher::from_env()?.map(Arc::new);
            let notification_worker = notification_cipher
                .clone()
                .map(tunnel_notifications::NotificationWorker::load)
                .transpose()?;
            let issuer = Arc::new(pki::Issuer::load(&pki)?);
            let root = std::fs::read_to_string(pki.join("root.pem"))?;
            let rotation =
                admin::GatewayRotation::load(gateway_identity, host, root, issuer.clone()).await?;
            let rx = rotation.subscribe();
            let relay_tls = rx.borrow().clone();
            let relay_listeners =
                gateway::RelayListeners::bind(quic_relay, kcp_relay, &relay_tls).await?;
            let (p2p, probe_socket) = gateway::P2pIngress::bind(p2p_probe, p2p_advertise).await?;
            let state = Arc::new(state::State::new(db, issuer.clone()));
            state
                .p2p_enabled
                .store(p2p.enabled(), std::sync::atomic::Ordering::Relaxed);
            let native = Arc::new(gateway::NativeIngress::new(native_bind.map(|ip| {
                gateway::NativeConfig {
                    ip,
                    ports: if native_ports.is_empty() {
                        std::iter::once(1024..=u16::MAX).collect()
                    } else {
                        native_ports
                    },
                    max_ports_per_provider: native_max_ports_per_provider.unwrap_or(0),
                }
            })));
            native.restore(&state).await?;
            admin::initialize_history(&state).await?;
            if let Some((control, relay)) = &split {
                tracing::info!(control = %control.local_addr()?, relay = %relay.local_addr()?, "独立入口已启动");
            }
            tracing::info!(gateway = %listener.local_addr()?, admin = %management.local_addr()?, "服务已启动");
            let result = tokio::select! {
                result = run_ingress(listener, split, state.clone(), rx.clone(), p2p.clone()) => result,
                result = p2p.run(probe_socket) => result,
                result = relay_listeners.run(state.clone(), rx) => result,
                result = public.run(state.clone()) => result,
                result = axum::serve(management, admin::router(state.clone(), native.clone(), web).layer(axum::Extension(notification_cipher)).layer(axum::Extension(rotation.clone())).layer(axum::Extension(public_endpoints)).into_make_service_with_connect_info::<SocketAddr>()) => result.map_err(Into::into),
                _ = admin::run_history(state.clone()) => Ok(()),
                _ = tunnel_notifications::NotificationWorker::run_optional(notification_worker, state.clone(), native.clone()) => Ok(()),
                result = tokio::signal::ctrl_c() => Ok(result?),
                _ = rotation.clone().run(&state.db) => Ok(()),
            };
            let _ =
                tokio::time::timeout(Duration::from_secs(5), admin::flush_history(&state)).await;
            result
        }
    }
}

fn parse_native_ports(value: &str) -> Result<RangeInclusive<u16>> {
    let (first, last) = value.split_once('-').unwrap_or((value, value));
    let first: u16 = first.parse().context("起始端口无效")?;
    let last: u16 = last.parse().context("结束端口无效")?;
    ensure!(first > 0 && first <= last, "端口范围必须位于 1-65535");
    Ok(first..=last)
}

async fn run_ingress(
    visitor: TcpListener,
    split: Option<(TcpListener, TcpListener)>,
    state: Arc<state::State>,
    tls: watch::Receiver<gateway::Tls>,
    p2p: Arc<gateway::P2pIngress>,
) -> Result<()> {
    use gateway::Role;
    match split {
        Some((control, relay)) => tokio::try_join!(
            gateway::run_with_p2p(
                control,
                state.clone(),
                tls.clone(),
                Role::Control,
                p2p.clone()
            ),
            gateway::run(relay, state.clone(), tls.clone(), Role::Relay),
            gateway::run_with_p2p(visitor, state, tls, Role::Visit, p2p),
        )
        .map(|_| ()),
        None => gateway::run_with_p2p(visitor, state, tls, Role::Shared, p2p).await,
    }
}

#[derive(Clone, ValueEnum)]
enum Driver {
    Sqlite,
    Postgres,
    Mysql,
}

#[derive(Args)]
struct DatabaseArgs {
    #[arg(long, value_enum, default_value = "sqlite")]
    database: Driver,
    #[arg(long, default_value = "data")]
    data: PathBuf,
}

impl DatabaseArgs {
    async fn open(self) -> Result<Database> {
        match self.database {
            Driver::Sqlite => tunnel_storage_sqlite::open(&self.data).await,
            Driver::Postgres => {
                let url =
                    std::env::var("XIGEXB_DATABASE_URL").context("请配置 PostgreSQL 连接字符串")?;
                tunnel_storage_postgres::open(&url).await
            }
            Driver::Mysql => {
                let url =
                    std::env::var("XIGEXB_DATABASE_URL").context("请配置 MySQL 连接字符串")?;
                tunnel_storage_mysql::open(&url).await
            }
        }
    }
}

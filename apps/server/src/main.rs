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
use tracing_subscriber::{Layer, layer::SubscriberExt, util::SubscriberInitExt};
use tunnel_pki as pki;
use tunnel_transport::{TransportToken, TransportTokenGate};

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
    /// 在离线环境下签发接续的在线中间 CA
    IssuePkiSuccessor {
        #[arg(long)]
        offline_root: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// 在新目录准备单机 CA 和根证书切换材料
    StagePki {
        #[arg(long, value_enum)]
        phase: PkiPhase,
        #[arg(long)]
        current: PathBuf,
        #[arg(long)]
        successor: Option<PathBuf>,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
    },
    /// 分批重加密通知渠道并预检旧包装密钥是否可撤下
    RewrapNotificationKeys {
        #[command(flatten)]
        database: DatabaseArgs,
        #[arg(long)]
        keyring: PathBuf,
        #[arg(long)]
        after_id: Option<String>,
        #[arg(long, default_value_t = 64, value_parser = clap::value_parser!(i64).range(1..=128))]
        limit: i64,
        #[arg(long)]
        verify_only: bool,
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

#[derive(Clone, ValueEnum)]
enum PkiPhase {
    Trust,
    Activate,
    Retire,
}

#[derive(Args)]
struct RunArgs {
    #[command(flatten)]
    database: DatabaseArgs,
    #[arg(long)]
    pki: PathBuf,
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    /// WSS 访问端业务入口
    #[arg(long, default_value = "127.0.0.1:8989")]
    gateway: SocketAddr,
    /// 设备控制入口
    #[arg(long, default_value = "127.0.0.1:8990")]
    control: SocketAddr,
    /// WSS 提供端工作连接入口
    #[arg(long, default_value = "127.0.0.1:8991")]
    relay: SocketAddr,
    /// 可选的独立设备注册入口
    #[arg(long, requires = "enrollment_client_ca")]
    enroll: Option<SocketAddr>,
    /// 注册入口专用客户端根 CA 的 PEM 文件
    #[arg(long, requires = "enroll")]
    enrollment_client_ca: Option<PathBuf>,
    /// 隧道入口口令文件
    #[arg(
        long,
        required_unless_present = "transport_token_ring_file",
        conflicts_with = "transport_token_ring_file"
    )]
    transport_token_file: Option<PathBuf>,
    /// 可热更新的隧道入口口令环文件
    #[arg(long, value_name = "FILE")]
    transport_token_ring_file: Option<PathBuf>,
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
    let level =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    // 第三方协议日志可能包含口令和业务数据，环境日志级别不能开启这些目标。
    let output = tracing_subscriber::fmt::layer().with_filter(
        tracing_subscriber::filter::filter_fn(|metadata| {
            let target = metadata.target();
            !target.starts_with("tokio_kcp::session")
                && !target.starts_with("tungstenite::handshake")
                && !target.starts_with("tungstenite::protocol")
        }),
    );
    tracing_subscriber::registry()
        .with(level)
        .with(output)
        .init();
    match Cli::parse().command {
        Command::InitPki { pki, offline_root } => pki::initialize(&pki, &offline_root),
        Command::IssuePkiSuccessor {
            offline_root,
            output,
        } => {
            let prepared = pki::issue_successor(&offline_root, &output)?;
            println!(
                "后继中间 CA [{}]，签发根 [{}]",
                prepared.issuer, prepared.signing_root
            );
            Ok(())
        }
        Command::StagePki {
            phase,
            current,
            successor,
            output,
            host,
        } => {
            let stage = match phase {
                PkiPhase::Trust => pki::TrustStage::Trust,
                PkiPhase::Activate => pki::TrustStage::Activate,
                PkiPhase::Retire => pki::TrustStage::Retire,
            };
            let prepared =
                pki::prepare_trust_stage(&current, successor.as_deref(), &output, &host, stage)?;
            println!(
                "预检通过。签发 CA [{}]，签发根 [{}]，信任根 [{}]",
                prepared.issuer,
                prepared.signing_root,
                prepared.trusted_roots.join(", ")
            );
            Ok(())
        }
        Command::RewrapNotificationKeys {
            database,
            keyring,
            after_id,
            limit,
            verify_only,
        } => {
            let cipher = tunnel_storage::notifications::NotificationCipher::from_keyring(&keyring)?;
            let result = database
                .open()
                .await?
                .rewrap_notification_keys(&cipher, after_id.as_deref(), limit, verify_only)
                .await?;
            println!(
                "当前密钥 [{}]，扫描 [{}]，更新 [{}]，冲突 [{}]，后续游标 [{}]",
                result.active_key_id,
                result.scanned,
                result.updated,
                result.conflicts,
                result.next_after_id.as_deref().unwrap_or("无")
            );
            Ok(())
        }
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
                enroll,
                enrollment_client_ca,
                transport_token_file,
                transport_token_ring_file,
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
            let endpoints = [
                ("业务访问", Some(gateway_addr)),
                ("控制", Some(control)),
                ("WSS 中继", Some(relay)),
                ("注册", enroll),
                ("管理", Some(admin_addr)),
                ("QUIC 中继", quic_relay),
                ("KCP 中继", kcp_relay),
                ("P2P 探测", p2p_probe),
                ("HTTP 代理", http_proxy),
                ("HTTPS 透传", https_proxy),
                ("HTTP CONNECT", tcpmux_proxy),
                ("HTTPS 终止", https_terminate),
            ];
            let reserved_ports = dedicated_ports(&endpoints)?;
            let token = match (transport_token_file, transport_token_ring_file) {
                (Some(path), None) => TransportTokenGate::fixed(TransportToken::load(&path).await?),
                (None, Some(path)) => TransportTokenGate::from_ring(path).await?,
                _ => anyhow::bail!("必须选择单口令文件或口令环文件"),
            };
            let enrollment_client_ca = match enrollment_client_ca {
                Some(path) => Some(
                    tokio::fs::read_to_string(path)
                        .await
                        .context("读取注册入口客户端 CA")?,
                ),
                None => None,
            };
            let listener = TcpListener::bind(gateway_addr)
                .await
                .context("绑定业务入口")?;
            let control = TcpListener::bind(control).await.context("绑定控制入口")?;
            let relay = TcpListener::bind(relay).await.context("绑定中继入口")?;
            let enrollment = match enroll {
                Some(address) => Some(TcpListener::bind(address).await.context("绑定注册入口")?),
                None => None,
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
            let public_endpoints = public.endpoints.clone();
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
            let rotation = admin::GatewayRotation::load(
                gateway_identity,
                host,
                root,
                issuer.clone(),
                enrollment_client_ca,
            )
            .await?;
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
                    ports: native_port_ranges(native_ports, &reserved_ports),
                    max_ports_per_provider: native_max_ports_per_provider.unwrap_or(0),
                }
            })));
            native.restore(&state).await?;
            admin::initialize_history(&state).await?;
            if let Some(enrollment) = &enrollment {
                tracing::info!(enroll = %enrollment.local_addr()?, "注册入口已启动");
            }
            tracing::info!(gateway = %listener.local_addr()?, control = %control.local_addr()?, relay = %relay.local_addr()?, admin = %management.local_addr()?, "服务已启动");
            let ingress = IngressListeners {
                visitor: listener,
                control,
                relay,
                enrollment,
            };
            let result = tokio::select! {
                result = ingress.run(state.clone(), rx.clone(), p2p.clone(), token.clone()) => result,
                result = p2p.run(probe_socket) => result,
                result = relay_listeners.run(state.clone(), rx, token.clone()) => result,
                _ = token.run_reload() => Ok(()),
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

fn dedicated_ports(endpoints: &[(&str, Option<SocketAddr>)]) -> Result<Vec<u16>> {
    let mut reserved = std::collections::BTreeMap::new();
    for (name, address) in endpoints
        .iter()
        .filter_map(|(name, address)| address.map(|address| (name, address)))
    {
        ensure!(address.port() > 0, "{name}入口必须配置固定的非零端口");
        if let Some(first) = reserved.insert(address.port(), name) {
            anyhow::bail!("{first}入口与{name}入口不能共用端口 {}", address.port());
        }
    }
    Ok(reserved.into_keys().collect())
}

fn native_port_ranges(
    mut configured: Vec<RangeInclusive<u16>>,
    reserved: &[u16],
) -> Vec<RangeInclusive<u16>> {
    if configured.is_empty() {
        configured.push(1024..=u16::MAX);
    }
    // 从原生端口白名单移除全部专用入口，避免后续映射占用其他角色的端口。
    let mut allowed = Vec::new();
    for range in configured {
        let mut start = u32::from(*range.start());
        let end = u32::from(*range.end());
        for port in reserved.iter().copied().filter(|port| range.contains(port)) {
            let port = u32::from(port);
            if start < port {
                allowed.push(start as u16..=(port - 1) as u16);
            }
            start = port + 1;
        }
        if start <= end {
            allowed.push(start as u16..=end as u16);
        }
    }
    allowed
}

struct IngressListeners {
    visitor: TcpListener,
    control: TcpListener,
    relay: TcpListener,
    enrollment: Option<TcpListener>,
}

impl IngressListeners {
    async fn run(
        self,
        state: Arc<state::State>,
        tls: watch::Receiver<gateway::Tls>,
        p2p: Arc<gateway::P2pIngress>,
        token: TransportTokenGate,
    ) -> Result<()> {
        use gateway::Role;
        let registration = async {
            match self.enrollment {
                Some(listener) => {
                    gateway::run(
                        listener,
                        state.clone(),
                        tls.clone(),
                        Role::Enroll,
                        token.clone(),
                    )
                    .await
                }
                None => std::future::pending().await,
            }
        };
        tokio::try_join!(
            registration,
            gateway::run_with_p2p(
                self.control,
                state.clone(),
                tls.clone(),
                Role::Control,
                p2p.clone(),
                token.clone()
            ),
            gateway::run(
                self.relay,
                state.clone(),
                tls.clone(),
                Role::Relay,
                token.clone()
            ),
            gateway::run_with_p2p(
                self.visitor,
                state.clone(),
                tls.clone(),
                Role::Visit,
                p2p,
                token.clone()
            ),
        )
        .map(|_| ())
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

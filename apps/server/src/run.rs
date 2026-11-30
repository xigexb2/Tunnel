//! 服务端启动、入口隔离与任务回收

use crate::{DatabaseArgs, metrics};
use anyhow::{Context, Result, ensure};
use clap::Args;
use std::{
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpListener, sync::oneshot};
use tunnel_gateway as gateway;
use tunnel_management as admin;
use tunnel_session as state;

mod bootstrap;
mod gateway_ha;
mod hooks;
mod ingress;
mod relay_args;
pub(crate) mod signal;
pub(crate) use gateway_ha::LeaseGuard;
pub(crate) use gateway_ha::Readiness as GatewayReadiness;
use ingress::{
    DeviceWebArgs, IngressListeners, dedicated_ports, native_port_ranges, parse_native_ports,
};

#[derive(Args)]
pub(crate) struct RunArgs {
    #[command(flatten)]
    database: DatabaseArgs,
    #[command(flatten)]
    gateway_ha: gateway_ha::Args,
    #[command(flatten)]
    bootstrap: bootstrap::BootstrapArgs,
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    /// WSS 访问端业务入口
    #[arg(long, default_value = "127.0.0.1:8989")]
    gateway: SocketAddr,
    /// 设备控制入口
    #[arg(long, default_value = "127.0.0.1:8990")]
    control: SocketAddr,
    #[command(flatten)]
    hooks: hooks::HookArgs,
    #[command(flatten)]
    device_web: DeviceWebArgs,
    /// WSS 提供端工作连接入口
    #[arg(long, default_value = "127.0.0.1:8991")]
    relay: SocketAddr,
    /// 可选的独立设备注册入口
    #[arg(long)]
    enroll: Option<SocketAddr>,
    /// 报名客户端根 CA 文件，优先于新部署生成的托管报名根
    #[arg(long, requires = "enroll")]
    enrollment_client_ca: Option<PathBuf>,
    /// 独立 QUIC 工作连接监听地址
    #[arg(long)]
    quic_relay: Option<SocketAddr>,
    /// 独立 KCP 工作连接监听地址
    #[arg(long)]
    kcp_relay: Option<SocketAddr>,
    /// 独立 TCP/TLS 工作连接监听地址
    #[arg(long)]
    tcp_relay: Option<SocketAddr>,
    /// 外层 WebSocket、内层双向 TLS 工作连接监听地址
    #[arg(long)]
    ws_tls_relay: Option<SocketAddr>,
    #[command(flatten)]
    relay_tuning: relay_args::ServerTuningArgs,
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
    /// 使用 QUIC 终止 HTTP/3 的 UDP 监听，可与 TCP HTTPS 同端口号
    #[arg(long, requires = "https_identity_pem")]
    https_http3: Option<SocketAddr>,
    /// 包含业务证书链和私钥的 PEM 文件，使用完整文件原子替换
    #[arg(long)]
    https_identity_pem: Option<PathBuf>,
    /// 预先绑定公网专用入口，允许无启用的公网路由时继续监听
    #[arg(long)]
    public_listen_always: bool,
    /// 公网 TCP 业务入口信任的上游代理 IP，可重复指定。
    #[arg(long)]
    public_trusted_proxy_ip: Vec<IpAddr>,
    /// 原生 TCP 端口信任的上游代理 IP，可重复指定。
    #[arg(long)]
    native_trusted_proxy_ip: Vec<IpAddr>,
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
    /// 经受信 HTTPS 入口访问管理台时，为会话设置 Secure 属性
    #[arg(long, env = "XIGEXB_ADMIN_SECURE_COOKIE")]
    admin_secure_cookie: bool,
    #[command(flatten)]
    metrics: metrics::Args,
    /// 持久化待确认的流量统计批次，目录由单个服务进程独占
    #[arg(long, env = "XIGEXB_FLOW_JOURNAL", value_name = "DIR")]
    flow_journal: Option<PathBuf>,
    /// 单个统计批次扫描的设备、凭据和映射组合数量
    #[arg(
        long,
        default_value_t = state::history::FLOW_BATCH_DEVICES_DEFAULT,
        value_parser = clap::value_parser!(u16).range(1..=i64::from(state::history::FLOW_BATCH_DEVICES_MAX))
    )]
    flow_batch_devices: u16,
    #[arg(long, default_value = "web/console/dist")]
    web: PathBuf,
}

pub(crate) async fn run(args: RunArgs, gateway_lease: &mut Option<LeaseGuard>) -> Result<()> {
    let RunArgs {
        database,
        gateway_ha,
        bootstrap,
        host,
        gateway: gateway_addr,
        control,
        hooks,
        device_web,
        relay,
        enroll,
        enrollment_client_ca,
        quic_relay,
        kcp_relay,
        tcp_relay,
        ws_tls_relay,
        relay_tuning,
        p2p_probe,
        p2p_advertise,
        http_proxy,
        https_proxy,
        tcpmux_proxy,
        https_terminate,
        https_http3,
        https_identity_pem,
        public_listen_always,
        public_trusted_proxy_ip,
        native_trusted_proxy_ip,
        native_bind,
        native_ports,
        native_max_ports_per_provider,
        admin: admin_addr,
        admin_secure_cookie,
        metrics,
        flow_journal,
        flow_batch_devices,
        web,
    } = args;
    let relay_transport = relay_tuning.transport();
    relay_transport.validate()?;
    let public_trusted_proxies = gateway::TrustedProxyPeers::new(public_trusted_proxy_ip)?;
    let native_trusted_proxies = gateway::TrustedProxyPeers::new(native_trusted_proxy_ip)?;
    ensure!(admin_addr.ip().is_loopback(), "管理后台只能绑定回环地址");
    let mut endpoints = Vec::from([
        ("业务访问", Some(gateway_addr)),
        ("控制", Some(control)),
        ("WSS 中继", Some(relay)),
        ("注册", enroll),
        ("管理", Some(admin_addr)),
        ("指标", metrics.address()),
        ("QUIC 中继", quic_relay),
        ("KCP 中继", kcp_relay),
        ("TCP/TLS 中继", tcp_relay),
        ("WS 内层 TLS 中继", ws_tls_relay),
        ("P2P 探测", p2p_probe),
        ("HTTP 代理", http_proxy),
        ("HTTPS 透传", https_proxy),
        ("HTTP CONNECT", tcpmux_proxy),
        ("HTTPS 终止", https_terminate),
    ]);
    endpoints.extend(hooks.reserved_endpoints());
    endpoints.extend(device_web.reserved_endpoints());
    // 预留钩子端口，避免原生映射在本地插件不可用时占用其监听端口
    let mut reserved_ports = dedicated_ports(&endpoints)?;
    ingress::reserve_http3_port(
        &mut reserved_ports,
        https_http3,
        [quic_relay, kcp_relay, p2p_probe],
    )?;
    let hooks = hooks.build()?;
    bootstrap.validate(enroll.is_some(), enrollment_client_ca.is_some())?;
    let data = database.data.clone();
    let _sqlite_gateway = if matches!(database.database, crate::Driver::Sqlite) {
        Some(tunnel_storage_sqlite::lock_gateway(&data).await?)
    } else {
        None
    };
    let shutdown = signal::shutdown();
    tokio::pin!(shutdown);
    let history_node = gateway_ha.node().map(str::to_owned);
    let Some(db) = gateway_ha
        .open(database, gateway_lease, shutdown.as_mut())
        .await?
    else {
        return Ok(());
    };
    let bootstrap::DeploymentSecurity {
        pki_path,
        issuer,
        root,
        enrollment_client_ca,
        token,
        notification_cipher,
        managed,
    } = bootstrap
        .load(&db, &data, enroll.is_some(), enrollment_client_ca)
        .await?;
    let notification_worker = notification_cipher
        .clone()
        .map(tunnel_notifications::NotificationWorker::load)
        .transpose()?;
    let material_rotation = admin::MaterialRotation::load(
        Some((&pki_path, issuer.fingerprint(), root.as_str())),
        data.clone(),
        host.clone(),
        notification_cipher.clone(),
        managed,
        token.status(),
    )?;
    let rotation = admin::GatewayRotation::load(
        data.join("gateway"),
        host,
        root,
        issuer.clone(),
        enrollment_client_ca,
    )
    .await?;
    let metrics = metrics
        .bind(gateway_lease.as_ref().map(LeaseGuard::readiness))
        .await?;
    let ws_tls_relay_endpoint = ws_tls_relay.or(device_web.address());
    let ingress = IngressListeners::bind(gateway_addr, control, relay, enroll, device_web).await?;
    let management = TcpListener::bind(admin_addr)
        .await
        .context("绑定管理入口")?;
    let public_config = gateway::PublicListenerConfig {
        http: http_proxy,
        https: https_proxy,
        tcpmux: tcpmux_proxy,
        termination: https_terminate.zip(https_identity_pem.clone()),
        http3: https_http3.zip(https_identity_pem),
    };
    let mut public = gateway::PublicListeners::configure(public_config, public_listen_always)
        .await?
        .with_trusted_proxies(public_trusted_proxies);
    let rx = rotation.subscribe();
    let relay_tls = rx.borrow().clone();
    let relay_listeners = gateway::RelayListeners::bind_with_tuning(
        quic_relay,
        kcp_relay,
        &relay_tls,
        relay_transport,
        relay_tuning.relay_quic_max_streams,
    )
    .await?;
    let stream_relays = gateway::StreamRelayListeners::bind(tcp_relay, ws_tls_relay).await?;
    let (p2p, probe_socket) =
        gateway::P2pIngress::bind_managed(p2p_probe, p2p_advertise, data.clone()).await?;
    let mut state = state::State::new(db, issuer.clone());
    state.history.set_gateway_node(history_node);
    relay_tuning.apply(&mut state);
    relay_args::enable_protocols(
        &mut state,
        [tcp_relay, kcp_relay, quic_relay, ws_tls_relay_endpoint],
    )?;
    let state = Arc::new(state);
    let journal = admin::initialize_history(&state, flow_journal, flow_batch_devices).await?;
    state.restore_route_bandwidth().await?;
    state
        .p2p_enabled
        .store(p2p.enabled(), std::sync::atomic::Ordering::Relaxed);
    let native_config = native_bind.map(|ip| gateway::NativeConfig {
        ip,
        ports: native_port_ranges(native_ports, &reserved_ports),
        max_ports_per_provider: native_max_ports_per_provider.unwrap_or(0),
    });
    let native = Arc::new(
        gateway::NativeIngress::new(native_config)
            .with_server_hooks(hooks.clone())
            .with_trusted_proxies(native_trusted_proxies),
    );
    native.restore(&state).await?;
    public.initialize(state.clone(), hooks.clone()).await?;
    let public_endpoints = public.endpoints.clone();
    admin::recover_public_configuration(&state, &public_endpoints).await?;
    let management_router = admin::router(state.clone(), native.clone(), web)
        .layer(axum::Extension(hooks.clone()))
        .layer(axum::Extension(admin::AdminCookiePolicy::new(
            admin_secure_cookie,
        )))
        .layer(axum::Extension(notification_cipher))
        .layer(axum::Extension(rotation.clone()))
        .layer(axum::Extension(public_endpoints.clone()))
        .layer(axum::Extension(token.status()))
        .layer(axum::Extension(material_rotation.clone()));
    let management_router = if let Some(journal) = &journal {
        management_router.layer(axum::Extension(journal.clone()))
    } else {
        management_router
    };
    ingress.report(management.local_addr()?)?;
    let (stop_metrics, metrics_shutdown) = oneshot::channel();
    let mut metrics = std::pin::pin!(metrics::Listener::run_optional(
        metrics,
        state.clone(),
        native.clone(),
        public_endpoints,
        metrics_shutdown,
    ));
    let mut metrics_finished = false;
    let result = tokio::select! {
        result = ingress.run(state.clone(), rx.clone(), p2p.clone(), token.clone(), hooks.clone()) => result,
        result = p2p.run(probe_socket) => result,
        result = relay_listeners.run_with_hooks(state.clone(), rx.clone(), token.clone(), hooks.clone()) => result,
        result = native.run_health() => result,
        result = stream_relays.run(state.clone(), rx, token.clone(), hooks.clone()) => result,
        _ = token.run_reload() => Ok(()),
        result = public.run_with_hooks(state.clone(), hooks) => result,
        result = &mut metrics => {
            metrics_finished = true;
            result
        },
        result = axum::serve(management, management_router.into_make_service_with_connect_info::<SocketAddr>()) => result.map_err(Into::into),
        _ = admin::run_history(state.clone(), journal.clone()) => Ok(()),
        _ = state.db.run_sqlite_checkpoint() => Ok(()),
        _ = admin::run_mapping_changes(state.clone(), native.clone()) => Ok(()),
        _ = tunnel_notifications::NotificationWorker::run_optional(notification_worker, state.clone(), native.clone()) => Ok(()),
        result = &mut shutdown => result,
        _ = rotation.clone().run(&state.db) => Ok(()),
        _ = material_rotation.run(&state.db) => Ok(()),
    };
    if let Some(lease) = gateway_lease.as_ref() {
        lease.start_draining();
    }
    let _ = stop_metrics.send(());
    let drain_metrics = async {
        if !metrics_finished && let Err(error) = metrics.await {
            tracing::warn!(%error, "关闭指标入口失败");
        }
    };
    let _ = tokio::join!(
        drain_metrics,
        tokio::time::timeout(
            Duration::from_secs(5),
            admin::flush_history(&state, journal.as_ref())
        )
    );
    result
}

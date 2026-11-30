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
pub(crate) mod signal;
pub(crate) use gateway_ha::LeaseGuard;
use ingress::IngressListeners;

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
    /// 经受信 HTTPS 入口访问管理台时，为会话设置 Secure 属性
    #[arg(long, env = "XIGEXB_ADMIN_SECURE_COOKIE")]
    admin_secure_cookie: bool,
    #[command(flatten)]
    metrics: metrics::Args,
    /// 持久化待确认的流量统计批次，目录由单个服务进程独占
    #[arg(long, env = "XIGEXB_FLOW_JOURNAL", value_name = "DIR")]
    flow_journal: Option<PathBuf>,
    /// 单个统计批次扫描的设备数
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
        relay,
        enroll,
        enrollment_client_ca,
        quic_relay,
        kcp_relay,
        tcp_relay,
        ws_tls_relay,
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
        admin_secure_cookie,
        metrics,
        flow_journal,
        flow_batch_devices,
        web,
    } = args;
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
    // 预留钩子端口，避免原生映射在本地插件不可用时占用其监听端口
    let reserved_ports = dedicated_ports(&endpoints)?;
    let hooks = hooks.build()?;
    bootstrap.validate(enroll.is_some(), enrollment_client_ca.is_some())?;
    let data = database.data.clone();
    let shutdown = signal::shutdown();
    tokio::pin!(shutdown);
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
        enrollment_root,
        token,
        notification_cipher,
        managed,
    } = bootstrap.load(&db, &data).await?;
    let enrollment_client_ca = match (enroll, enrollment_client_ca) {
        (_, Some(path)) => Some(
            tokio::fs::read_to_string(path)
                .await
                .context("读取注册入口客户端 CA")?,
        ),
        (Some(_), None) => Some(
            enrollment_root
                .context("当前部署缺少托管报名根，请提供独立的 --enrollment-client-ca")?,
        ),
        (None, None) => None,
    };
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
    )?;
    let rotation = admin::GatewayRotation::load(
        data.join("gateway"),
        host,
        root,
        issuer.clone(),
        enrollment_client_ca,
    )
    .await?;
    let metrics = metrics.bind().await?;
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
    let rx = rotation.subscribe();
    let relay_tls = rx.borrow().clone();
    let relay_listeners = gateway::RelayListeners::bind(quic_relay, kcp_relay, &relay_tls).await?;
    let stream_relays = gateway::StreamRelayListeners::bind(tcp_relay, ws_tls_relay).await?;
    let (p2p, probe_socket) = gateway::P2pIngress::bind(p2p_probe, p2p_advertise).await?;
    let state = Arc::new(state::State::new(db, issuer.clone()));
    let journal = admin::initialize_history(&state, flow_journal, flow_batch_devices).await?;
    state.restore_route_bandwidth().await?;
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
    let management_router = admin::router(state.clone(), native.clone(), web)
        .layer(axum::Extension(admin::AdminCookiePolicy::new(
            admin_secure_cookie,
        )))
        .layer(axum::Extension(notification_cipher))
        .layer(axum::Extension(rotation.clone()))
        .layer(axum::Extension(public_endpoints))
        .layer(axum::Extension(token.status()))
        .layer(axum::Extension(material_rotation.clone()));
    let management_router = if let Some(journal) = &journal {
        management_router.layer(axum::Extension(journal.clone()))
    } else {
        management_router
    };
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
    let (stop_metrics, metrics_shutdown) = oneshot::channel();
    let mut metrics = std::pin::pin!(metrics::Listener::run_optional(
        metrics,
        state.clone(),
        metrics_shutdown,
    ));
    let mut metrics_finished = false;
    let result = tokio::select! {
        result = ingress.run(state.clone(), rx.clone(), p2p.clone(), token.clone(), hooks.clone()) => result,
        result = p2p.run(probe_socket) => result,
        result = relay_listeners.run_with_hooks(state.clone(), rx.clone(), token.clone(), hooks.clone()) => result,
        result = stream_relays.run(state.clone(), rx, token.clone(), hooks) => result,
        _ = token.run_reload() => Ok(()),
        result = public.run(state.clone()) => result,
        result = &mut metrics => {
            metrics_finished = true;
            result
        },
        result = axum::serve(management, management_router.into_make_service_with_connect_info::<SocketAddr>()) => result.map_err(Into::into),
        _ = admin::run_history(state.clone(), journal.clone()) => Ok(()),
        _ = tunnel_notifications::NotificationWorker::run_optional(notification_worker, state.clone(), native.clone()) => Ok(()),
        result = &mut shutdown => result,
        _ = rotation.clone().run(&state.db) => Ok(()),
        _ = material_rotation.run(&state.db) => Ok(()),
    };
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

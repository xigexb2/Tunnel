//! 创建单节点业务运行时，按维护需要回收监听与后台任务。

use super::{
    RunArgs, bootstrap, compatibility,
    ingress::{self, IngressListeners, ManagementListeners},
    mqtt, relay_args,
};
use crate::{acme, backup, metrics};
use anyhow::{Context, Result};
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::sync::oneshot;
use tunnel_gateway as gateway;
use tunnel_management as admin;
use tunnel_notifications::NotificationWorker;
use tunnel_session as state;
use tunnel_storage::GatewayDatabaseGuard;

/// 单个网关代次退出后交给监督器处理的原因
pub(super) enum Exit {
    Shutdown,
    Restore(uuid::Uuid),
    ReopenForMaterials(String),
    ReopenForCompatibility,
}

/// 运行一个持有安全材料和监听的网关代次，退出前释放监听与任务
pub(super) async fn run(
    args: RunArgs,
    database_guard: Option<&GatewayDatabaseGuard>,
    mut shutdown: Pin<&mut impl Future<Output = Result<()>>>,
    backup: Arc<backup::Backup>,
    sessions: Arc<tokio::sync::Mutex<std::collections::HashMap<String, state::LoginSession>>>,
    shutdown_notifications: &mut Option<Arc<NotificationWorker>>,
) -> Result<Exit> {
    let RunArgs {
        database,
        bootstrap,
        host,
        gateway: gateway_addr,
        control,
        hooks,
        device_web,
        relay,
        quic_relay,
        mqtt_profiles,
        kcp_relay,
        tcp_relay,
        ws_tls_relay,
        relay_tuning,
        p2p_probe,
        http_proxy,
        https_proxy,
        https_terminate,
        public_listen_always,
        public_trusted_proxy_ip,
        native_trusted_proxy_ip,
        native_bind,
        ssh_gateway_listen,
        native_max_ports_per_provider,
        admin: admin_addr,
        acme_lego,
        acme_staging,
        metrics,
        flow_batch_devices,
    } = args;
    let relay_transport = relay_tuning.transport();
    relay_transport.validate()?;
    let public_trusted_proxies = gateway::TrustedProxyPeers::new(public_trusted_proxy_ip)?;
    let native_trusted_proxies = gateway::TrustedProxyPeers::new(native_trusted_proxy_ip)?;

    let quic_relay = quic_relay.unwrap_or(relay);
    let mut endpoints = Vec::from([
        ("业务访问", Some(gateway_addr)),
        ("控制", Some(control)),
        ("TCP 中继", Some(relay)),
        ("管理", Some(admin_addr)),
        ("指标", metrics.address()),
        ("TCP/TLS 中继", tcp_relay),
        ("WS 内层 TLS 中继", ws_tls_relay),
        ("HTTP 代理", http_proxy),
        ("HTTPS 透传", https_proxy),
        ("HTTPS 终止", https_terminate),
        ("SSH 网关", ssh_gateway_listen),
    ]);
    endpoints.extend(hooks.reserved_endpoints());
    endpoints.extend(device_web.reserved_endpoints());
    let compatibility = compatibility::Ports::new(
        endpoints,
        vec![
            ("QUIC 中继", Some(quic_relay)),
            ("KCP 中继", Some(kcp_relay)),
            ("访问者 QUIC", Some(gateway_addr)),
            ("独立 P2P 探测", p2p_probe),
            ("管理 HTTP/3", Some(admin_addr)),
        ],
        native_bind,
    )?;
    let hooks = hooks.build()?;
    bootstrap.validate()?;
    let acme = acme::Renewal::load(acme_lego, acme_staging)?;
    let disk_path = match database.database {
        crate::Driver::Sqlite => database.data.resolve()?,
        _ => std::env::current_dir().context("读取服务端工作目录")?,
    };
    let db = match database_guard {
        Some(guard) => guard.open_database().await?,
        None => database.open().await?,
    };
    backup.load(&db).await?;
    let bootstrap::DeploymentSecurity {
        trust,
        issuer,
        root,
        token,
        notification_cipher,
        device_key_cipher,
        managed,
        rotation_root,
    } = bootstrap.load(&db).await?;
    let notification_worker = notification_cipher
        .clone()
        .map(NotificationWorker::load)
        .transpose()?
        .map(Arc::new);
    shutdown_notifications.clone_from(&notification_worker);

    let material_rotation = admin::MaterialRotation::load(
        Some(trust),
        host.clone(),
        notification_cipher.clone(),
        managed,
        token.status(),
        rotation_root,
    )?;
    let rotation = admin::GatewayRotation::load(&db, host.clone(), root, issuer.clone()).await?;
    let metrics = metrics.bind().await?;
    let ingress = IngressListeners::bind(gateway_addr, control, relay, device_web).await?;
    let gateway_addr = ingress.visitor_addr()?;
    let management = ManagementListeners::bind(admin_addr, rotation.subscribe()).await?;
    let public_config = gateway::PublicListenerConfig {
        http: http_proxy,
        https: https_proxy,
        termination: https_terminate,
    };
    let mut public = gateway::PublicListeners::configure(public_config, public_listen_always)?
        .with_trusted_proxies(public_trusted_proxies);
    let rx = rotation.subscribe();
    let relay_tls = rx.borrow().clone();
    let relay_listeners = gateway::RelayListeners::bind_with_tuning(
        Some(quic_relay),
        Some(kcp_relay),
        &relay_tls,
        relay_transport,
        relay_tuning.relay_quic_max_streams,
    )
    .await?;
    let stream_relays = gateway::StreamRelayListeners::bind(tcp_relay, ws_tls_relay).await?;
    let (p2p, probe_socket) =
        ingress::bind_probe(gateway_addr, p2p_probe, &host, issuer.clone()).await?;
    let visitor_quic = gateway::QuicVisitor::bind(
        gateway_addr,
        &relay_tls,
        (p2p_probe.is_none() && p2p.enabled()).then_some(p2p.as_ref()),
    )?;
    let mut state = state::State::new(db, issuer.clone());
    state.sessions = sessions;
    state.domain_key_cipher = Some(device_key_cipher.clone());
    relay_tuning.apply(&mut state);
    relay_args::enable_protocols(
        &mut state,
        [Some(relay), Some(kcp_relay), Some(quic_relay), Some(relay)],
    )?;
    let mqtt = admin::MqttDeploymentProfiles::open(
        &state.db,
        mqtt_profiles.as_deref(),
        device_key_cipher.clone(),
    )
    .await?;
    mqtt.bind_state(&mut state);
    let mqtt_peers = mqtt.peers(&state.db).await?;
    state.relay_protocols.insert(state::RelayProtocol::Mqtt)?;
    let geo = tunnel_geox::GeoX::open(state.db.geox_store()).await?;
    let (mqtt_updates, mqtt_registrations) = tokio::sync::watch::channel(mqtt_peers);
    let state = Arc::new(state);
    state.client_protocols.start(&state);
    let proxies = admin::DownloadProxies::open(&state, device_key_cipher.clone()).await?;
    admin::initialize_history(&state, flow_batch_devices).await?;
    state.restore_route_bandwidth().await?;
    state
        .p2p_enabled
        .store(p2p.enabled(), std::sync::atomic::Ordering::Relaxed);
    let validation = compatibility.clone();
    let compat_clients = admin::compat_clients::CompatClients::new(
        state.clone(),
        device_key_cipher.clone(),
        move |frp, neutrino| {
            let prepared = validation.prepare(frp, neutrino)?;
            Ok(validation.compatibility_reserved(&prepared))
        },
    );
    let mut compat_updates = compat_clients.subscribe();
    let (frp_settings, neutrino_settings) = compat_clients.load().await?;
    let frp_revision = frp_settings.revision;
    let neutrino_revision = neutrino_settings.revision;
    let prepared = async {
        let prepared = compatibility.prepare(&frp_settings, &neutrino_settings)?;
        anyhow::ensure!(
            compat_clients
                .check_reserved_ports(&compatibility.compatibility_reserved(&prepared))
                .await?,
            "兼容客户端入口端口已被原生映射或 Web 入口占用"
        );
        Ok(prepared)
    }
    .await;
    let reserved_ports = match &prepared {
        Ok(prepared) => &prepared.reserved,
        Err(error) => {
            tracing::warn!(%error, "兼容客户端设置与当前启动环境不匹配");
            compatibility.core_reserved()
        }
    };
    let native = ingress::native_ingress(
        native_bind,
        reserved_ports,
        native_max_ports_per_provider,
        hooks.clone(),
        native_trusted_proxies,
    );
    native.restore(&state).await?;
    let compatibility::Listeners {
        frp: frp_listener,
        neutrino: neutrino_listener,
    } = compatibility::bind(
        prepared,
        &compat_clients,
        frp_revision,
        neutrino_revision,
        &state,
        &native,
    )
    .await;
    public.initialize(state.clone(), hooks.clone()).await?;
    let public_endpoints = public.endpoints.clone();
    admin::recover_public_configuration(&state, &public_endpoints).await?;
    let visitor_host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let visitor_gateway =
        admin::VisitorGateway(format!("wss://{visitor_host}:{}", gateway_addr.port()));
    let port_probe = admin::PortPoolProbe::default();
    let management_router =
        admin::router(state.clone(), native.clone(), crate::console_assets::ASSETS)
            .layer(axum::Extension(admin::backup::BackupExtension(
                backup.service(state.clone()),
            )))
            .layer(axum::Extension(visitor_gateway))
            .layer(axum::Extension(geo.clone()))
            .layer(axum::Extension(proxies.clone()))
            .layer(axum::Extension(port_probe.clone()))
            .layer(axum::Extension(mqtt.catalog().clone()))
            .layer(axum::Extension(mqtt.clone()))
            .layer(axum::Extension(acme.availability()))
            .layer(axum::Extension(hooks.clone()))
            .layer(axum::Extension(notification_cipher))
            .layer(axum::Extension(device_key_cipher))
            .layer(axum::Extension(rotation.clone()))
            .layer(axum::Extension(compat_clients))
            .layer(axum::Extension(public_endpoints.clone()))
            .layer(axum::Extension(token.status()))
            .layer(axum::Extension(material_rotation.clone()));
    let enrollment_router = super::enrollment::router(state.clone(), token.clone());
    let security_policy = admin::SecurityPolicy::open(&state)
        .await
        .context("加载管理入口安全策略")?;
    let login_ip_bans = admin::LoginIpBans::open(
        &state,
        security_policy.settings().await.max_ip_locks as usize,
    )
    .await
    .context("加载管理入口 IP 封禁记录")?;
    let role_permissions = admin::RolePermissions::open(&state)
        .await
        .context("加载管理台角色授权")?;
    let appearance = admin::Appearance::open(&state)
        .await
        .context("加载管理台外观设置")?;
    let management_router = admin::ClientIp::attach(management_router)
        .layer(axum::Extension(login_ip_bans))
        .layer(axum::Extension(security_policy))
        .layer(axum::Extension(appearance))
        .layer(axum::Extension(role_permissions));
    ingress.report(management.local_addr()?)?;
    let (stop_metrics, metrics_shutdown) = oneshot::channel();
    let mut metrics = std::pin::pin!(metrics::Listener::run_optional(
        metrics,
        state.clone(),
        native.clone(),
        public_endpoints.clone(),
        backup.clone(),
        metrics_shutdown,
    ));
    let mut metrics_finished = false;
    let mut mqtt_bridge = std::pin::pin!(gateway::run_mqtt(
        mqtt_registrations,
        state.clone(),
        rx.clone(),
        hooks.clone()
    ));
    let mut mqtt_finished = false;
    let compat_shutdown = tokio_util::sync::CancellationToken::new();
    let mut frp_run = std::pin::pin!(compatibility::run_frp(
        frp_listener,
        compat_shutdown.clone()
    ));
    let mut neutrino_run = std::pin::pin!(compatibility::run_neutrino(
        neutrino_listener,
        state.clone(),
        native.clone(),
        compat_shutdown.clone(),
    ));
    let mut neutrino_finished = false;
    let mut frp_finished = false;
    let management_shutdown = tokio_util::sync::CancellationToken::new();
    let mut management_run = std::pin::pin!(management.run(
        management_router,
        enrollment_router,
        management_shutdown.clone(),
    ));
    let mut management_finished = false;
    let mut exit = Exit::Shutdown;
    // 备份和业务共用运行代次，覆盖恢复交给监督器独占执行。
    let online_backup = Box::pin(backup.run(&state.db));
    let result = tokio::select! {
        result = ingress.run(state.clone(), rx.clone(), p2p.clone(), token.clone(), hooks.clone()) => result,
        result = p2p.run(probe_socket) => result,
        result = visitor_quic.run(state.clone(), rx.clone(), p2p.clone(), token.clone(), hooks.clone()) => result,
        result = relay_listeners.run_with_hooks(state.clone(), rx.clone(), token.clone(), hooks.clone()) => result,
        result = native.run_health() => result,
        result = stream_relays.run(state.clone(), rx.clone(), token.clone(), hooks.clone()) => result,
        changed = compat_updates.changed() => {
            changed.context("兼容客户端配置通知已关闭")?;
            exit = Exit::ReopenForCompatibility;
            Ok(())
        },
        result = &mut neutrino_run => {
            neutrino_finished = true;
            result
        },
        result = &mut frp_run => {
            frp_finished = true;
            result
        },
        result = &mut mqtt_bridge => {
            mqtt_finished = true;
            result
        },
        _ = mqtt::watch(&mqtt, &state.db, mqtt_updates) => Ok(()),
        _ = token.run_reload() => Ok(()),
        result = public.run_with_hooks(state.clone(), hooks) => result,
        result = &mut metrics => {
            metrics_finished = true;
            result
        },
        result = &mut management_run => {
            management_finished = true;
            result
        },
        _ = admin::run_history(state.clone()) => Ok(()),
        _ = port_probe.run(&state, &native, &public_endpoints) => Ok(()),
        _ = state.db.run_sqlite_checkpoint() => Ok(()),
        _ = admin::run_mapping_changes(state.clone(), native.clone()) => Ok(()),
        _ = geo.run(Arc::new(proxies)) => Ok(()),
        _ = acme.run(state.clone()) => Ok(()),
        _ = NotificationWorker::run_optional(notification_worker, state.clone(), native.clone(), &disk_path) => Ok(()),
        id = online_backup => {
            exit = Exit::Restore(id);
            Ok(())
        },
        result = shutdown.as_mut() => result,
        _ = rotation.clone().run(&state.db) => Ok(()),
        generation = material_rotation.run(&state.db) => {
            exit = Exit::ReopenForMaterials(generation);
            Ok(())
        },
    };
    let _ = stop_metrics.send(());
    compat_shutdown.cancel();
    management_shutdown.cancel();
    // 管理入口先送完正在处理的保存响应，再随代次关闭。
    let drain_metrics = async {
        if !metrics_finished && let Err(error) = metrics.await {
            tracing::warn!(%error, "关闭指标入口失败");
        }
    };
    let drain_mqtt = async {
        if !mqtt_finished {
            let _ = tokio::time::timeout(Duration::from_secs(9), &mut mqtt_bridge).await;
        }
    };
    let drain_frp = async {
        if !frp_finished {
            match tokio::time::timeout(Duration::from_secs(5), &mut frp_run).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!(%error, "关闭 FRP 入口失败"),
                Err(_) => tracing::warn!("关闭 FRP 入口超时"),
            }
        }
    };
    let drain_neutrino = async {
        if !neutrino_finished {
            match tokio::time::timeout(Duration::from_secs(5), &mut neutrino_run).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!(%error, "关闭中微子入口失败"),
                Err(_) => tracing::warn!("关闭中微子入口超时"),
            }
        }
    };
    let drain_management_and_history = async {
        if !management_finished {
            let _ = tokio::time::timeout(Duration::from_secs(3), &mut management_run).await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(admin::flush_history(&state), state.client_protocols.flush()).0
        })
        .await;
    };
    tokio::join!(
        drain_metrics,
        drain_mqtt,
        drain_frp,
        drain_neutrino,
        drain_management_and_history
    );
    result?;
    Ok(exit)
}

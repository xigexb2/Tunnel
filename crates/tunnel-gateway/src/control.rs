//! 设备控制连接接管、命令收发和证书状态追踪

use super::ServerHooks;
use super::server_hooks::{Admission, Event, Subject};
use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{sync::mpsc, time::interval};
use tunnel_pki as pki;
use tunnel_protocol::{CONTROL_WS_PROTOCOL, Request, Response};
use tunnel_session::metrics::communication;
use tunnel_session::{Control, DevicePresence, DeviceUse, SnapshotExchange, State};
use tunnel_storage::Client;
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

mod capabilities;
pub(super) use capabilities::ControlCapabilities;
mod device_extensions;
mod device_logs;
mod endpoint_ingress;
mod lease;
mod liveness;
mod managed_visitors;
pub(crate) mod mapping_assignments;
mod visitor_ports;

pub(super) async fn control(
    state: Arc<State>,
    mut socket: Socket,
    device: Client,
    fingerprint: String,
    expires: i64,
    (capabilities, device_use): (ControlCapabilities, DeviceUse),
    (source, hooks): (SocketAddr, &ServerHooks),
) -> Result<()> {
    capabilities.validate_profile(&state)?;
    capabilities.validate_endpoint()?;
    let endpoint = capabilities.endpoint;
    if endpoint {
        ensure!(
            state.db.endpoint_is_enabled(&device.id).await?,
            "Endpoint 设备未登记或已停用"
        );
    }
    let owner = state
        .db
        .device_owner(&device.id)
        .await?
        .context("设备未关联账号")?;
    let subject = Subject {
        state: &state,
        device: &device,
        owner: &owner,
        device_use: &device_use,
        source,
    };
    if !matches!(
        hooks.confirm(Event::Login, &mut socket, &subject).await?,
        Admission::Allowed
    ) {
        communication::admission_failed();
        return Ok(());
    }
    ensure!(pki::now() < expires, "控制证书已过期");
    let was_online = matches!(
        state.device_presence(&device.id).await,
        DevicePresence::Connected(_)
    );
    // 控制队列可容纳同一批并发工作请求。
    let (tx, mut rx) = mpsc::channel(256);
    let (snapshot_tx, mut snapshot_rx) = mpsc::channel(8);
    let (visitor_port_tx, mut visitor_port_rx) = mpsc::channel(8);
    let generation = Uuid::new_v4();
    let mut endpoint_dispatcher = endpoint.then(endpoint_ingress::Dispatcher::new);
    let synchronize_mappings =
        !endpoint && capabilities.mapping_assignment && capabilities.config_snapshot;
    let mapping_updates = synchronize_mappings.then(|| Arc::new(tokio::sync::Notify::new()));
    let mut visits = (!capabilities.mqtt).then(|| managed_visitors::VisitorControl {
        owner: &owner,
        device: &device.id,
        generation,
        grant: Uuid::new_v4(),
        xtcp_retry: capabilities.xtcp_retry,
        listener_reserve: capabilities.visitor_listener,
        visitor_source: capabilities.visitor_listener && capabilities.target_headers,
        active: false,
    });
    let (identity_generation, certificate_issued_at) = state
        .db
        .confirm_device_identity(&device.id, &fingerprint)
        .await?;
    let mut end_reason = "peer_closed";
    let heartbeat_state = state
        .register_control(
            &device.id,
            &device_use,
            Control {
                generation,
                connected_at: pki::now(),
                heartbeat_secs: capabilities.heartbeat_secs,
                heartbeat: None,
                resources: Default::default(),
                // Endpoint 只承载入口和托管访问端会话，禁止领取提供端工作票据。
                // `visits` 仍按普通访问端能力建立，确保服务端可以下发一致的入口配置。
                managed: !endpoint,
                visits: None,
                visitor_ports: (capabilities.visitor_listener && !capabilities.mqtt)
                    .then_some(visitor_port_tx),
                peer_generation: capabilities.peer_generation,
                profile: capabilities.profile.clone(),
                commands: tx,
                work_latency: Arc::default(),
                certificate: fingerprint.clone(),
                identity_generation,
                udp_session: capabilities.udp_session,
                proxy_protocol: capabilities.proxy_protocol,
                proxy_protocol_v1: capabilities.proxy_protocol_v1,
                proxy_udp: capabilities.proxy_udp,
                target_headers: capabilities.target_headers,
                p2p: capabilities.p2p,
                snapshots: capabilities.config_snapshot.then_some(snapshot_tx),
                mapping_assignments: (!endpoint).then_some(Default::default()),
                mapping_updates: mapping_updates.clone(),
                work_revision: capabilities.work_revision,
                relay_protocols: capabilities.relay_protocols,
                relay_compression: capabilities.relay_compression,
            },
        )
        .await?;
    if endpoint {
        // 新控制代次接管时立即撤销旧端口状态，防止旧连接的延迟报告回写。
        state
            .endpoint_port_status
            .activate(&device.id, generation)
            .await;
    }
    let lease = lease::RegisteredControl::new(&state, &device.id, generation);
    let mut audit = state.history.connection(
        owner.clone(),
        device.id.clone(),
        source,
        generation,
        if capabilities.mqtt {
            "mqtt"
        } else {
            CONTROL_WS_PROTOCOL
        },
    );
    let mut runtime = Some(device_extensions::RuntimeControl::new(
        &owner,
        &device,
        generation,
        capabilities.device_logs,
        capabilities.ddns,
    ));
    let liveness = liveness::Liveness::new(heartbeat_state);
    let session = async {
        wire::send(&mut socket, &Response::Ready).await?;
        if let Some(dispatcher) = &mut endpoint_dispatcher {
            dispatcher
                .dispatch(&state, &mut socket, &owner, &device.id, generation)
                .await?;
        }
        if let Some(activity) = &capabilities.mqtt_activity {
            activity.advance(tunnel_session::mqtt_runtime::MqttStage::Connected);
        }
        state
            .record_client_protocol(&device.id, generation, capabilities.peer_generation)
            .await;
        let _mapping_sync = mapping_updates.map(|updates| {
            mapping_assignments::Task::start(
                state.clone(),
                owner.clone(),
                device.id.clone(),
                generation,
                updates,
            )
        });
        if was_online {
            communication::reconnected();
            tracing::debug!(
                device = %device.id,
                peer_generation = capabilities.peer_generation,
                "设备控制连接已重建并确认协议代次"
            );
        } else {
            communication::online();
            tracing::info!(
                device = %device.id,
                peer_generation = capabilities.peer_generation,
                "设备控制连接已确认协议代次"
            );
        }
        let mut tick = interval(Duration::from_secs(3));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                peer = liveness.read(&mut socket) => {
                    let Some(request) = peer? else { break; };
                    handle_peer(&state, &mut socket, request, capabilities.config_snapshot, visits.is_some(), capabilities.endpoint, runtime.as_mut(), (&owner, &device.id, source), generation).await?;
                }
                exchange = snapshot_rx.recv(), if capabilities.config_snapshot => {
                    let Some(exchange) = exchange else {
                        end_reason = "replaced";
                        break;
                    };
                    ensure!(pki::now() < expires && !device_use.is_revoked(), "控制证书已失效");
                    handle_snapshot((&mut socket, &liveness), exchange, expires, &device_use,
                        &state, (&owner, &device.id, generation), runtime.as_mut()).await?;
                }
                exchange = visitor_port_rx.recv(), if capabilities.visitor_listener && visits.is_some() => {
                    let Some(exchange) = exchange else {
                        end_reason = "replaced";
                        break;
                    };
                    ensure!(pki::now() < expires && !device_use.is_revoked(), "控制证书已失效");
                    visitor_ports::exchange(&state, &mut socket, &liveness, exchange, runtime.as_mut()).await?;
                }
                command = rx.recv() => {
                    let Some(command) = command else {
                        end_reason = "replaced";
                        break;
                    };
                    ensure!(pki::now() < expires, "控制证书已过期");
                    wire::send(&mut socket, &command).await?;
                }
                _ = tick.tick() => {
                    ensure!(pki::now() < expires, "控制证书已过期");
                    if liveness.expired() {
                        end_reason = "heartbeat_timeout";
                        break;
                    }
                    match heartbeat(
                        hooks, &subject, (&mut socket, &liveness),
                        capabilities.config_snapshot, visits.is_some(), capabilities.endpoint, runtime.as_mut(), generation,
                    ).await? {
                        Admission::Allowed => {}
                        Admission::Rejected => {
                            end_reason = "heartbeat_hook";
                            wire::send(&mut socket, &Response::Error {
                                message: "设备心跳未通过准入策略".into(),
                            }).await?;
                            break;
                        }
                        Admission::PeerClosed => break,
                    }
                    if rx.is_closed() {
                        end_reason = "replaced";
                        break;
                    }
                    ensure!(pki::now() < expires, "控制证书已过期");
                    if let Some(visits) = &mut visits {
                        visits.renew(&state, &mut socket, &liveness, runtime.as_mut()).await?;
                    }
                    if let Some(dispatcher) = &mut endpoint_dispatcher {
                        dispatcher
                            .dispatch(&state, &mut socket, &owner, &device.id, generation)
                            .await?;
                    }
                    if let Some(runtime) = &mut runtime {
                        if !capabilities.mqtt {
                            runtime.send(&state, &mut socket, visits.as_ref()).await?;
                        }
                        runtime.poll_logs(&mut socket).await?;
                    }
                    let requested = state.db.requested_device_rotation(&device.id, &fingerprint, certificate_issued_at).await?;
                    let next = match requested {
                        Some(operation_id) if capabilities.rotation => Response::RotateIdentity { operation_id },
                        _ => Response::Heartbeat { rotate: requested.is_some() },
                    };
                    wire::send(&mut socket, &next).await?;
                    if matches!(next, Response::Heartbeat { .. }) { communication::heartbeat_sent(); }
                }
            }
        }
        Ok(())
    };
    let result = tokio::select! {
        biased;
        _ = device_use.cancelled() => Ok(()),
        result = session => result,
    };
    audit.reason(if device_use.is_revoked() {
        "certificate_revoked"
    } else if pki::now() >= expires {
        "certificate_expired"
    } else if liveness.expired() {
        "heartbeat_timeout"
    } else if result.is_err() {
        "connection_error"
    } else {
        end_reason
    });
    state
        .endpoint_port_status
        .clear_generation(&device.id, generation)
        .await;
    state
        .endpoint_ingress
        .clear_generation(&device.id, generation)
        .await;
    lease.close().await;
    result
}

async fn handle_snapshot(
    (socket, liveness): (&mut Socket, &liveness::Liveness),
    exchange: SnapshotExchange,
    expires: i64,
    device_use: &DeviceUse,
    state: &State,
    provider: (&str, &str, Uuid),
    mut runtime: Option<&mut device_extensions::RuntimeControl<'_>>,
) -> Result<()> {
    if exchange.reply.is_closed() {
        return Ok(());
    }
    let command = exchange.command;
    let version = command.version();
    let expected = command.expected_stage();
    let received = tokio::time::timeout(Duration::from_secs(4), async {
        wire::send(
            socket,
            &Response::ConfigSnapshot {
                message: command.clone(),
            },
        )
        .await?;
        mapping_assignments::record_dispatch(state, provider, &command).await?;
        loop {
            let request = liveness.read(socket).await?.context("主控制连接已关闭")?;
            if matches!(
                request,
                Request::VisitorConfigApplied { .. } | Request::VisitorListenerReserved { .. }
            ) {
                continue;
            }
            if let Some(runtime) = runtime.as_deref_mut()
                && runtime.handle_request(state, socket, &request).await?
            {
                continue;
            }
            let Request::ConfigSnapshot { message } = request else {
                anyhow::bail!("主控制连接收到不支持的请求");
            };
            if message.version == version
                && (message.stage == expected
                    || message.stage == tunnel_protocol::snapshot::Stage::Rejected)
            {
                return Ok(message);
            }
        }
    })
    .await
    .context("主控制连接等待配置确认超时")??;
    ensure!(
        pki::now() < expires && !device_use.is_revoked(),
        "控制证书已失效"
    );
    let _ = exchange.reply.send(received);
    Ok(())
}

async fn handle_peer(
    state: &State,
    socket: &mut Socket,
    request: Request,
    snapshots: bool,
    visitor: bool,
    endpoint: bool,
    runtime: Option<&mut device_extensions::RuntimeControl<'_>>,
    identity: (&str, &str, SocketAddr),
    generation: Uuid,
) -> Result<()> {
    match request {
        Request::ConfigSnapshot { .. } if snapshots => {}
        Request::VisitorConfigApplied { .. } | Request::VisitorListenerReserved { .. }
            if visitor => {}
        Request::EndpointIngressApplied { applied } if endpoint => {
            applied.validate()?;
            if !state
                .endpoint_ingress
                .accepts_applied(identity.1, generation, &applied)
                .await
            {
                tracing::warn!(
                    endpoint = identity.1,
                    grant = %applied.grant,
                    revision = %applied.revision,
                    "丢弃过期或非当前 Endpoint 入口回执"
                );
                return Ok(());
            }
            let status = match applied.status {
                tunnel_protocol::endpoint_ingress::AppliedStatus::Applied => "applied",
                tunnel_protocol::endpoint_ingress::AppliedStatus::Rejected => "rejected",
                tunnel_protocol::endpoint_ingress::AppliedStatus::Unsupported => "unsupported",
                tunnel_protocol::endpoint_ingress::AppliedStatus::Occupied => "occupied",
            };
            let reason = applied.reason.as_deref().unwrap_or("none");
            let reason = format!("status={status} reason={reason}");
            state.history.operation_with_source(
                identity.0,
                identity.1,
                "endpoint_ingress.apply",
                &reason,
                Some(identity.2.ip()),
            );
            tracing::info!(
                grant = %applied.grant,
                revision = %applied.revision,
                status = ?applied.status,
                "Endpoint 公网入口配置回执"
            );
        }
        Request::EndpointPortStatus { report } if endpoint => {
            if !state
                .endpoint_ingress
                .accepts_port_status(identity.1, generation, &report)
                .await
            {
                tracing::warn!(
                    endpoint = identity.1,
                    revision = %report.revision,
                    "丢弃过期或非当前 Endpoint 端口状态"
                );
                return Ok(());
            }
            // 只接受当前 Endpoint 端口资源中的协议状态，防止合法设备密钥伪造其他端口。
            let endpoint_id = identity.1;
            let resources = state.db.port_pool_entries().await?;
            let authorized = |entry: &tunnel_protocol::endpoint_port_status::Entry| {
                resources.iter().any(|resource| {
                    resource.endpoint_ids.iter().any(|id| id == endpoint_id)
                        && resource.port == entry.port
                        && match entry.protocol {
                            tunnel_protocol::endpoint_port_status::Protocol::Tcp => {
                                resource.tcp_allocated
                            }
                            tunnel_protocol::endpoint_port_status::Protocol::Udp => {
                                resource.udp_allocated
                            }
                        }
                })
            };
            if report.entries.iter().any(|entry| !authorized(entry)) {
                tracing::warn!(
                    endpoint = endpoint_id,
                    "丢弃包含未授权端口的 Endpoint 状态快照"
                );
                return Ok(());
            }
            state
                .endpoint_port_status
                .record(identity.1, generation, &report)
                .await?;
        }
        request @ (Request::DeviceRuntimeApplied { .. }
        | Request::DeviceLogs { .. }
        | Request::DeviceResources { .. }
        | Request::DdnsObservation { .. }
        | Request::DdnsClientUpdateResult { .. }) => {
            let runtime = runtime.context("主控制连接未启用设备运行消息")?;
            ensure!(
                runtime.handle_request(state, socket, &request).await?,
                "主控制连接收到未协商的设备日志"
            );
        }
        _ => anyhow::bail!("主控制连接收到不支持的请求"),
    }
    Ok(())
}

async fn heartbeat(
    hooks: &ServerHooks,
    subject: &Subject<'_>,
    (socket, liveness): (&mut Socket, &liveness::Liveness),
    snapshots: bool,
    visitor: bool,
    endpoint: bool,
    mut runtime: Option<&mut device_extensions::RuntimeControl<'_>>,
    generation: Uuid,
) -> Result<Admission> {
    let decision = hooks.heartbeat_allowed(subject);
    tokio::pin!(decision);
    loop {
        tokio::select! {
            biased;
            _ = subject.device_use.cancelled() => return Ok(Admission::PeerClosed),
            allowed = &mut decision => {
                return Ok(if allowed { Admission::Allowed } else { Admission::Rejected });
            }
            incoming = liveness.read(socket) => {
                let Some(request) = incoming? else { return Ok(Admission::PeerClosed); };
                handle_peer(subject.state, socket, request, snapshots, visitor, endpoint, runtime.as_deref_mut(), (subject.owner, &subject.device.id, subject.source), generation).await?;
            }
        }
    }
}

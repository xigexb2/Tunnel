//! 设备控制连接接管、命令收发和证书状态追踪

use super::ServerHooks;
use super::server_hooks::{Admission, Event, Subject};
use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{sync::mpsc, time::interval};
use tunnel_pki as pki;
use tunnel_protocol::{Request, Response, SUBPROTOCOL, relay_protocol::RelayProtocols};
use tunnel_session::{Control, DeviceUse, SnapshotExchange, State};
use tunnel_storage::Client;
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

mod device_extensions;
mod device_logs;
mod liveness;
mod managed_visitors;
pub(crate) mod mapping_assignments;

#[derive(Default)]
pub(super) struct ControlCapabilities {
    pub(super) managed: bool,
    pub(super) profile: Option<Arc<tunnel_protocol::device_profile::DeviceProfile>>,
    pub(super) peer_generation: u8,
    pub(super) relay_protocols: Option<RelayProtocols>,
    pub(super) relay_compression: Option<bool>,
    pub(super) udp_session: bool,
    pub(super) proxy_protocol: bool,
    pub(super) proxy_udp: bool,
    pub(super) p2p: bool,
    pub(super) p2p_candidates: bool,
    pub(super) p2p_managed: bool,
    pub(super) p2p_provider_audit: bool,
    pub(super) p2p_provider_replay: bool,
    pub(super) p2p_reuse: bool,
    pub(super) p2p_signed_lease: bool,
    pub(super) p2p_prewarm: bool,
    pub(super) p2p_traffic: bool,
    pub(super) p2p_traffic_replay: bool,
    pub(super) p2p_path_selection: bool,
    pub(super) p2p_attempt: Option<Uuid>,
    pub(super) p2p_backoff: Option<tunnel_protocol::p2p::BackoffReason>,
    pub(super) rotation: bool,
    pub(super) config_snapshot: bool,
    pub(super) mapping_assignment: bool,
    pub(super) work_revision: bool,
    pub(super) device_logs: bool,
    pub(super) runtime_session: bool,
    pub(super) xtcp_retry: bool,
    pub(super) heartbeat_secs: Option<u16>,
}

pub(super) async fn control(
    state: Arc<State>,
    mut socket: Socket,
    device: Client,
    fingerprint: String,
    expires: i64,
    (capabilities, device_use): (ControlCapabilities, DeviceUse),
    (source, hooks): (SocketAddr, &ServerHooks),
) -> Result<()> {
    validate_profile(&state, &capabilities)?;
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
        return Ok(());
    }
    ensure!(pki::now() < expires, "控制证书已过期");
    let provider = device.role == "provider";
    // 提供端允许 256 条并发工作，控制队列也应能容纳同一批建连请求。
    let (tx, mut rx) = mpsc::channel(if provider { 256 } else { 32 });
    let (snapshot_tx, mut snapshot_rx) = mpsc::channel(8);
    let generation = Uuid::new_v4();
    let managed_provider = capabilities.managed && provider;
    let synchronize_mappings =
        managed_provider && capabilities.mapping_assignment && capabilities.config_snapshot;
    let mapping_updates = synchronize_mappings.then(|| Arc::new(tokio::sync::Notify::new()));
    let visits = (capabilities.managed && device.role == "visitor").then(|| {
        managed_visitors::VisitorControl {
            owner: &owner,
            device: &device.id,
            generation,
            grant: Uuid::new_v4(),
            xtcp_retry: capabilities.xtcp_retry,
        }
    });
    let (identity_generation, retired_certificate) = state
        .db
        .confirm_device_identity(&device.id, &fingerprint)
        .await?;
    if let Some(retired) = retired_certificate {
        state.stop_certificate(&device.id, &retired);
    }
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
                provider,
                managed: capabilities.managed,
                visits: None,
                peer_generation: capabilities.peer_generation,
                profile: capabilities.profile.clone(),
                commands: tx,
                work_latency: Arc::default(),
                certificate: fingerprint.clone(),
                identity_generation,
                udp_session: capabilities.udp_session,
                proxy_protocol: capabilities.proxy_protocol,
                proxy_udp: capabilities.proxy_udp,
                p2p: capabilities.p2p,
                snapshots: capabilities.config_snapshot.then_some(snapshot_tx),
                mapping_assignments: managed_provider.then(Default::default),
                mapping_updates: mapping_updates.clone(),
                work_revision: capabilities.work_revision,
                relay_protocols: capabilities.relay_protocols,
                relay_compression: capabilities.relay_compression,
            },
        )
        .await?;
    let mut audit = state.history.connection(
        owner.clone(),
        device.id.clone(),
        source,
        generation,
        SUBPROTOCOL,
    );
    let mut runtime = capabilities.managed.then(|| {
        device_extensions::RuntimeControl::new(
            &owner,
            &device,
            generation,
            capabilities.device_logs,
            capabilities.runtime_session,
        )
    });
    let liveness = liveness::Liveness::new(heartbeat_state);
    let result = async {
        wire::send(&mut socket, &Response::Ready).await?;
        let _mapping_sync = mapping_updates.map(|updates| {
            mapping_assignments::Task::start(state.clone(), owner.clone(), device.id.clone(), generation, updates)
        });
        tracing::info!(
            device = %device.id,
            peer_generation = capabilities.peer_generation,
            "已协商设备控制兼容代次"
        );
        let mut tick = interval(Duration::from_secs(3));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                peer = liveness.read(&mut socket) => {
                    let Some(request) = peer? else { break; };
                    handle_peer(&state, &mut socket, request, capabilities.config_snapshot, visits.is_some(), runtime.as_mut()).await?;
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
                        capabilities.config_snapshot, visits.is_some(), runtime.as_mut(),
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
                    if let Some(visits) = &visits {
                        visits.renew(&state, &mut socket, &liveness, runtime.as_mut()).await?;
                    }
                    if let Some(runtime) = &mut runtime {
                        runtime.send(&state, &mut socket, visits.as_ref()).await?;
                        runtime.poll_logs(&mut socket).await?;
                    }
                    let requested = state.db.requested_device_rotation(&device.id, &fingerprint).await?;
                    let next = match requested {
                        Some(operation_id) if capabilities.rotation => Response::RotateIdentity { operation_id },
                        _ => Response::Heartbeat { rotate: requested.is_some() },
                    };
                    wire::send(&mut socket, &next).await?;
                }
            }
        }
        Ok(())
    }
    .await;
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
    state.close_control(&device.id, generation).await;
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
    runtime: Option<&mut device_extensions::RuntimeControl<'_>>,
) -> Result<()> {
    match request {
        Request::ConfigSnapshot { .. } if snapshots => {}
        Request::VisitorConfigApplied { .. } if visitor => {}
        request @ (Request::DeviceRuntimeApplied { .. } | Request::DeviceLogs { .. }) => {
            let runtime = runtime.context("主控制连接收到未协商的设备日志")?;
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
    mut runtime: Option<&mut device_extensions::RuntimeControl<'_>>,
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
                handle_peer(subject.state, socket, request, snapshots, visitor, runtime.as_deref_mut()).await?;
            }
        }
    }
}

fn validate_profile(state: &State, capabilities: &ControlCapabilities) -> Result<()> {
    use std::sync::atomic::Ordering;
    use tunnel_protocol::device_profile::FeatureGate;
    let Some(profile) = &capabilities.profile else {
        return Ok(());
    };
    for (gate, expected) in &profile.feature_gates {
        let enabled = match gate {
            FeatureGate::ConfigSnapshot => capabilities.config_snapshot,
            FeatureGate::P2p => capabilities.p2p && state.p2p_enabled.load(Ordering::Relaxed),
            FeatureGate::ProxyProtocol => capabilities.proxy_protocol,
            FeatureGate::UdpSession => capabilities.udp_session,
        };
        ensure!(enabled == *expected, "网关无法协商设备功能 {gate:?}");
    }
    Ok(())
}

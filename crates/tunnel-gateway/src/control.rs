//! 设备控制连接接管、命令收发和证书状态追踪

use super::ServerHooks;
use super::server_hooks::{Admission, Event, Subject};
use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{sync::mpsc, time::interval};
use tunnel_pki as pki;
use tunnel_protocol::{Request, Response, SUBPROTOCOL, relay_protocol::RelayProtocols};
use tunnel_session::{Control, DeviceUse, SnapshotExchange, State};
use tunnel_storage::Device;
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

#[derive(Default)]
pub(super) struct ControlCapabilities {
    pub(super) peer_generation: u8,
    pub(super) relay_protocols: Option<RelayProtocols>,
    pub(super) relay_compression: Option<bool>,
    pub(super) udp_session: bool,
    pub(super) proxy_protocol: bool,
    pub(super) p2p: bool,
    pub(super) p2p_candidates: bool,
    pub(super) p2p_traffic: bool,
    pub(super) p2p_path_selection: bool,
    pub(super) p2p_attempt: Option<Uuid>,
    pub(super) rotation: bool,
    pub(super) config_snapshot: bool,
}

pub(super) async fn control(
    state: Arc<State>,
    mut socket: Socket,
    device: Device,
    fingerprint: String,
    expires: i64,
    (capabilities, device_use): (ControlCapabilities, DeviceUse),
    (source, hooks): (SocketAddr, &ServerHooks),
) -> Result<()> {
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
    let (tx, mut rx) = mpsc::channel(32);
    let (snapshot_tx, mut snapshot_rx) = mpsc::channel(8);
    let generation = Uuid::new_v4();
    let identity_generation = state
        .db
        .confirm_device_identity(&device.id, &fingerprint)
        .await?;
    let mut end_reason = "peer_closed";
    {
        let mut controls = state.controls.lock().await;
        ensure!(!device_use.is_revoked(), "设备已吊销");
        ensure!(
            controls
                .get(&device.id)
                .is_none_or(|control| control.identity_generation <= identity_generation),
            "已有更新证书的控制连接"
        );
        controls.insert(
            device.id.clone(),
            Control {
                generation,
                commands: tx,
                certificate: fingerprint.clone(),
                identity_generation,
                udp_session: capabilities.udp_session,
                proxy_protocol: capabilities.proxy_protocol,
                p2p: capabilities.p2p,
                snapshots: capabilities.config_snapshot.then_some(snapshot_tx),
                relay_protocols: capabilities.relay_protocols,
                relay_compression: capabilities.relay_compression,
            },
        );
    }
    let mut audit = state.history.connection(
        owner.clone(),
        device.id.clone(),
        source,
        generation,
        SUBPROTOCOL,
    );
    let result = async {
        wire::send(&mut socket, &Response::Ready).await?;
        tracing::info!(
            device = %device.id,
            peer_generation = capabilities.peer_generation,
            "已协商设备控制兼容代次"
        );
        let mut tick = interval(Duration::from_secs(3));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                peer = wire::control_value::<Request>(&mut socket) => {
                    match peer? {
                        None => break,
                        Some(Request::ConfigSnapshot { .. }) if capabilities.config_snapshot => {}
                        Some(_) => anyhow::bail!("主控制连接收到不支持的请求"),
                    }
                }
                exchange = snapshot_rx.recv(), if capabilities.config_snapshot => {
                    let Some(exchange) = exchange else {
                        end_reason = "replaced";
                        break;
                    };
                    ensure!(pki::now() < expires && !device_use.is_revoked(), "控制证书已失效");
                    handle_snapshot(&mut socket, exchange, expires, &device_use).await?;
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
                    match hooks.confirm(Event::Heartbeat, &mut socket, &subject).await? {
                        Admission::Allowed => {}
                        Admission::Rejected => {
                            end_reason = "heartbeat_hook";
                            break;
                        }
                        Admission::PeerClosed => break,
                    }
                    if rx.is_closed() {
                        end_reason = "replaced";
                        break;
                    }
                    ensure!(pki::now() < expires, "控制证书已过期");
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
    } else if result.is_err() {
        "connection_error"
    } else {
        end_reason
    });
    let mut controls = state.controls.lock().await;
    if controls
        .get(&device.id)
        .is_some_and(|value| value.generation == generation)
    {
        controls.remove(&device.id);
    }
    result
}

async fn handle_snapshot(
    socket: &mut Socket,
    exchange: SnapshotExchange,
    expires: i64,
    device_use: &DeviceUse,
) -> Result<()> {
    if exchange.reply.is_closed() {
        return Ok(());
    }
    let command = exchange.command;
    let received = tokio::time::timeout(Duration::from_secs(4), async {
        wire::send(socket, &Response::ConfigSnapshot { message: command }).await?;
        loop {
            let request = wire::control_value::<Request>(socket)
                .await?
                .context("主控制连接已关闭")?;
            let Request::ConfigSnapshot { message } = request else {
                anyhow::bail!("主控制连接收到不支持的请求");
            };
            if message.version == command.version()
                && (message.stage == command.expected_stage()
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

//! 控制连接消息的处理与客户端工作任务调度。

use crate::{
    DeviceExtensionsChannel, audit, ddns, device_resources, managed_visitors, relay_pool, snapshot,
};
use anyhow::{Context, Result};
use futures_util::StreamExt;
use std::{future::pending, sync::Arc, time::Duration};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval, timeout_at},
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::{IO_TIMEOUT_SECS, Request, Response, ddns::Assignment, device_logs::Event};
use tunnel_transport as wire;

use super::service::{PreparedControl, rotate_identity};

mod commands;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn control(
    config: &Config,
    id: &Arc<ActiveIdentity>,
    actor: &'static str,
    slots: &Arc<Semaphore>,
    jobs: &mut JoinSet<()>,
    prepared: PreparedControl,
    extensions: &mut DeviceExtensionsChannel,
    observed_identity: watch::Receiver<Arc<ActiveIdentity>>,
) -> Result<ActiveIdentity> {
    let PreparedControl {
        mut socket,
        relay,
        bridge,
    } = prepared;
    let bridge_handle = bridge.as_ref().map(wire::BridgeClient::handle);
    let p2p_enabled = bridge.is_none() && !id.tls.uses_upstream_proxy();
    let mut traffic = crate::service::console::Traffic::default();
    let mut heartbeat = socket.control_heartbeat_secs().map(|secs| {
        let mut heartbeat = interval(Duration::from_secs(u64::from(secs)));
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Skip);
        heartbeat
    });
    let receive_timeout = Duration::from_secs(IO_TIMEOUT_SECS);
    let mut receive_deadline = Instant::now() + receive_timeout;
    extensions.logs.record(Event::ControlConnected);
    audit::success(actor, &config.endpoint, "control.ready", "phase=online");
    let relay_pool = relay.as_ref().map(relay_pool::RelayConnectors::start);
    let mut visitors = bridge
        .is_none()
        .then(|| managed_visitors::ManagedVisitors::new(config, observed_identity));
    // 控制连接换证或断线时只释放借用，保留入口管理器和回执队列供下次连接使用。
    let (mut ingress_config, mut ingress_applied, mut ingress_status) = extensions
        .ingress
        .as_mut()
        .map_or((None, None, None), |channel| {
            (
                Some(&channel.config),
                Some(&mut channel.applied),
                Some(&mut channel.status),
            )
        });
    let mut rotation: Option<std::pin::Pin<Box<_>>> = None;
    let mut retry_at = Instant::now();
    let mut snapshots = snapshot::LocalSnapshots::default();
    let mut assembly = tunnel_protocol::endpoint_ingress::transfer::Assembly::default();
    let mut last_runtime = None;
    let mut last_visitor_applied = true;
    let mut ddns_assignments: Vec<Assignment> = Vec::new();
    let mut ddns_scheduler = ddns::Scheduler::default();
    let mut ddns_tick = interval(Duration::from_secs(30));
    ddns_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    // 旧网关会拒绝未知消息。未确认能力时连采样任务也不启动。
    let report_resources = socket.device_resources();
    let resources = device_resources::reports();
    tokio::pin!(resources);
    loop {
        while jobs.try_join_next().is_some() {}
        let reservation_deadline = visitors
            .as_ref()
            .and_then(|visitor| visitor.next_reservation_expiration());
        // 换证在独立连接进行，签发慢或失败时保持原控制连接正常收发。
        let response = tokio::select! {
            response = timeout_at(receive_deadline, wire::control_value(&mut socket)) => {
                let response = response.context("等待网关控制消息超时")??
                    .context("网关控制连接已结束")?;
                receive_deadline = Instant::now() + receive_timeout;
                response
            }
            _ = async {
                match reservation_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => pending().await,
                }
            } => {
                if let Some(visitors) = &mut visitors {
                    visitors.expire_reservations();
                }
                continue;
            }
            _ = async {
                match &mut heartbeat {
                    Some(heartbeat) => { heartbeat.tick().await; }
                    None => pending().await,
                }
            } => {
                wire::send(&mut socket, &Request::ControlHeartbeat).await?;
                traffic.sent();
                continue;
            }
            applied = extensions.applied.recv() => {
                let (session, revision, applied) = applied.ok_or_else(|| anyhow::anyhow!("设备运行配置任务已停止"))?;
                let current = (revision.as_str(), applied);
                if last_runtime.as_ref().is_none_or(|(prior, result): &(String, bool)| (prior.as_str(), *result) != current) {
                    last_runtime = Some((revision.clone(), applied));
                    extensions.logs.record(if applied { Event::RuntimeApplied } else { Event::RuntimeApplyFailed });
                }
                wire::send(&mut socket, &Request::DeviceRuntimeApplied { session, revision, applied }).await?;
                continue;
            }
            ingress_applied = async {
                match ingress_applied.as_mut() {
                    Some(channel) => channel.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let applied = ingress_applied.ok_or_else(|| anyhow::anyhow!("Endpoint 入口管理器已停止"))?;
                applied.validate()?;
                wire::send(&mut socket, &Request::EndpointIngressApplied { applied }).await?;
                continue;
            }
            endpoint_status = async {
                match ingress_status.as_mut() {
                    Some(channel) => channel.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let report = endpoint_status
                    .ok_or_else(|| anyhow::anyhow!("Endpoint 端口状态管理器已停止"))?;
                report.validate()?;
                wire::send(&mut socket, &Request::EndpointPortStatus { report }).await?;
                continue;
            }
            Some(report) = resources.next(), if report_resources => {
                wire::send(&mut socket, &Request::DeviceResources { report }).await?;
                continue;
            }
            _ = ddns_tick.tick(), if !ddns_assignments.is_empty() => {
                for report in ddns_scheduler
                    .observe_due(&mut ddns_assignments, &config.dial, tunnel_pki::now())
                    .await
                {
                    wire::send(&mut socket, &report).await?;
                }
                continue;
            }
            renewed = async {
                match &mut rotation {
                    Some(job) => job.await,
                    None => pending().await,
                }
            } => {
                match renewed {
                    Ok(new) => return Ok(new),
                    Err(error) => {
                        extensions.logs.record(Event::IdentityRotationFailed);
                        audit::failure(
                            actor,
                            &config.endpoint,
                            "identity.rotate",
                            "retrying",
                            &format!("error={error:#}"),
                        );
                    }
                }
                rotation = None;
                retry_at = Instant::now() + Duration::from_secs(15);
                continue;
            }
        };
        let response = match response {
            Response::EndpointIngressPart { part } if ingress_config.is_some() => {
                let Some(config) = assembly.push(part)? else {
                    continue;
                };
                Response::EndpointIngressConfig { config }
            }
            Response::EndpointIngressPart { .. } => anyhow::bail!("普通客户端禁止接收入口材料"),
            _ if assembly.in_progress() => anyhow::bail!("Endpoint 入口快照传输中断"),
            response => response,
        };
        match response {
            Response::DeviceLogPoll => {
                if let Some(batch) = extensions.logs.batch() {
                    wire::send(&mut socket, &batch).await?;
                }
                continue;
            }
            Response::DeviceLogAck { batch_id } => {
                extensions.logs.acknowledge(batch_id);
                continue;
            }
            Response::VisitorConfig { config } => {
                let applied = match &mut visitors {
                    Some(visitors) => visitors.apply(config).await,
                    None => Request::VisitorConfigApplied {
                        grant: config.grant,
                        revision: config.revision,
                        applied: config.routes.is_empty(),
                    },
                };
                let success =
                    matches!(applied, Request::VisitorConfigApplied { applied: true, .. });
                if !success && last_visitor_applied {
                    extensions.logs.record(Event::VisitorConfigRejected);
                }
                last_visitor_applied = success;
                wire::send(&mut socket, &applied).await?;
                continue;
            }
            Response::ReserveVisitorListener { reservation } => {
                let id = reservation.id;
                let status = match &mut visitors {
                    Some(visitors) => visitors.reserve(reservation),
                    None => tunnel_protocol::managed_visitors::ListenerStatus::Unavailable,
                };
                wire::send(
                    &mut socket,
                    &Request::VisitorListenerReserved { id, status },
                )
                .await?;
                continue;
            }
            Response::EndpointIngressConfig { config } => {
                config.validate()?;
                if let Some(channel) = ingress_config.as_mut() {
                    if channel.send(config.clone()).await.is_err() {
                        let applied = tunnel_protocol::endpoint_ingress::Applied {
                            grant: config.grant,
                            revision: config.revision,
                            status: tunnel_protocol::endpoint_ingress::AppliedStatus::Rejected,
                            sequence: config.sequence,
                            digest: config.digest.clone(),
                            reason: Some("endpoint_ingress_manager_stopped".into()),
                        };
                        wire::send(&mut socket, &Request::EndpointIngressApplied { applied })
                            .await?;
                    }
                } else {
                    let applied = tunnel_protocol::endpoint_ingress::Applied {
                        grant: config.grant,
                        revision: config.revision,
                        status: tunnel_protocol::endpoint_ingress::AppliedStatus::Unsupported,
                        sequence: config.sequence,
                        digest: config.digest.clone(),
                        reason: Some("endpoint_ingress_runtime_not_enabled".into()),
                    };
                    wire::send(&mut socket, &Request::EndpointIngressApplied { applied }).await?;
                }
                continue;
            }
            Response::DeviceRuntimeConfig { config } => {
                if bridge.is_none() {
                    for assignment in &config.ddns {
                        assignment.validate()?;
                    }
                    ddns_assignments = config.ddns.clone();
                    ddns_scheduler.replace(&ddns_assignments);
                    extensions.config.send_replace(Some(config));
                } else {
                    wire::send(
                        &mut socket,
                        &Request::DeviceRuntimeApplied {
                            session: config.session,
                            revision: config.revision,
                            applied: false,
                        },
                    )
                    .await?;
                }
                continue;
            }
            Response::ConfigSnapshot { message } => {
                let ack = snapshots.confirm(message);
                wire::send(&mut socket, &Request::ConfigSnapshot { message: ack }).await?;
                continue;
            }
            Response::RotateIdentity { operation_id } => {
                if rotation.is_none() && Instant::now() >= retry_at {
                    rotation = Some(Box::pin(rotate_identity(
                        config,
                        id,
                        bridge_handle.as_ref(),
                        Some(operation_id),
                    )));
                }
                continue;
            }
            Response::Heartbeat { rotate: true } => {
                traffic.received();
                if rotation.is_none() && Instant::now() >= retry_at {
                    rotation = Some(Box::pin(rotate_identity(
                        config,
                        id,
                        bridge_handle.as_ref(),
                        None,
                    )));
                }
                continue;
            }
            Response::Heartbeat { .. } => {
                traffic.received();
                continue;
            }
            command => commands::dispatch(
                command,
                commands::Context {
                    actor,
                    config,
                    id,
                    slots,
                    jobs,
                    relay_pool: relay_pool.as_ref(),
                    bridge_handle: bridge_handle.as_ref(),
                    p2p_enabled,
                    traffic: &mut traffic,
                    logs: &extensions.logs,
                },
            )?,
        }
    }
}

#![forbid(unsafe_code)]

//! 设备只处理经过网关认证的工作命令和管理端下发的业务配置。

use anyhow::{Context, Result, bail};
use std::{future::pending, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    sync::{Semaphore, mpsc, watch},
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval, timeout_at},
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::{
    IO_TIMEOUT_SECS, Kind, Request, Response, device_logs::Event, proxy_protocol,
    relay_protocol::RelayWorkMode,
};
use tunnel_transport as wire;

mod device_logs;
mod managed_visitors;
pub mod operations;
mod p2p;
pub mod plugins;
mod relay_pool;
mod service;
mod snapshot;
mod udp;
mod visitor;
mod work;
use service::expect_ready;
use work::{Endpoint, WorkTarget, work};

pub use device_logs::{DeviceLogArchive, DeviceLogCapture};
pub use relay_pool::{MAX_RELAY_POOL_SIZE, RelayOptions};
pub use service::{PreparedControl, prepare_control, serve_monitored, service, validate_relay};
pub use tunnel_transport::{RelayClientTuning, RelayFeatures, RelayTransportTuning};
pub use visitor::{PrivateVisit, VisitRoute, VisitorListener, visit};

pub struct DeviceExtensionsChannel {
    pub config: watch::Sender<Option<tunnel_protocol::device_extensions::Config>>,
    pub applied: mpsc::Receiver<(uuid::Uuid, String, bool)>,
    pub logs: DeviceLogCapture,
}

async fn control(
    config: &Config,
    id: &Arc<ActiveIdentity>,
    slots: &Arc<Semaphore>,
    jobs: &mut JoinSet<()>,
    prepared: PreparedControl,
    extensions: &mut DeviceExtensionsChannel,
    observed_identity: watch::Receiver<Arc<ActiveIdentity>>,
) -> Result<ActiveIdentity> {
    let p2p_enabled = !id.tls.uses_upstream_proxy();
    let PreparedControl { mut socket, relay } = prepared;
    let mut heartbeat = socket.control_heartbeat_secs().map(|secs| {
        let mut heartbeat = interval(Duration::from_secs(u64::from(secs)));
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Skip);
        heartbeat
    });
    let receive_timeout = Duration::from_secs(IO_TIMEOUT_SECS);
    let mut receive_deadline = Instant::now() + receive_timeout;
    extensions.logs.record(Event::ControlConnected);
    tracing::info!("控制连接已就绪");
    let relay_pool = relay.as_ref().map(relay_pool::RelayConnectors::start);
    let mut visitors = managed_visitors::ManagedVisitors::new(config, observed_identity);
    let mut rotation: Option<std::pin::Pin<Box<_>>> = None;
    let mut retry_at = Instant::now();
    let mut snapshots = snapshot::LocalSnapshots::default();
    let target_trust: Arc<str> = Arc::from(config.root.as_str());
    let mut last_runtime = None;
    let mut last_visitor_applied = true;
    loop {
        while jobs.try_join_next().is_some() {}
        // 换证在独立连接进行，签发慢或失败时保持原控制连接正常收发。
        let response = tokio::select! {
            response = timeout_at(receive_deadline, wire::control_value(&mut socket)) => {
                let response = response.context("等待网关控制消息超时")??
                    .context("网关控制连接已结束")?;
                receive_deadline = Instant::now() + receive_timeout;
                response
            }
            _ = async {
                match &mut heartbeat {
                    Some(heartbeat) => { heartbeat.tick().await; }
                    None => pending().await,
                }
            } => {
                wire::send(&mut socket, &Request::ControlHeartbeat).await?;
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
                        tracing::warn!(%error, "设备轮换失败，将重试");
                    }
                }
                rotation = None;
                retry_at = Instant::now() + Duration::from_secs(15);
                continue;
            }
        };
        let mut revision = None;
        let mut target_authority = None;
        let mut target_settings = None;
        let (ticket, target, action, (protocol, compression)) = match response {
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
                let applied = visitors.apply(config).await;
                let success =
                    matches!(applied, Request::VisitorConfigApplied { applied: true, .. });
                if !success && last_visitor_applied {
                    extensions.logs.record(Event::VisitorConfigRejected);
                }
                last_visitor_applied = success;
                wire::send(&mut socket, &applied).await?;
                continue;
            }
            Response::DeviceRuntimeConfig { config } => {
                extensions.config.send_replace(Some(config));
                continue;
            }
            Response::ConfigSnapshot { message } => {
                let ack = snapshots.confirm(message);
                wire::send(&mut socket, &Request::ConfigSnapshot { message: ack }).await?;
                continue;
            }
            Response::RotateIdentity { operation_id } => {
                if rotation.is_none() && Instant::now() >= retry_at {
                    rotation = Some(Box::pin(config.rotate(id, Some(operation_id))));
                }
                continue;
            }
            Response::Heartbeat { rotate: true } => {
                if rotation.is_none() && Instant::now() >= retry_at {
                    rotation = Some(Box::pin(config.rotate(id, None)));
                }
                continue;
            }
            Response::Heartbeat { .. } => continue,
            Response::Open {
                ticket,
                target,
                kind,
            } => (
                ticket,
                target,
                match kind {
                    Kind::Tcp => RelayWork::Tcp(None),
                    Kind::Udp => RelayWork::Udp {
                        session: false,
                        proxy: None,
                    },
                },
                (None, None),
            ),
            Response::OpenProxyTcp {
                ticket,
                target,
                version,
                source,
                destination,
            } => (
                ticket,
                target,
                RelayWork::Tcp(Some(ProxyTcp {
                    version,
                    source,
                    destination,
                })),
                (None, None),
            ),
            Response::OpenDatagrams { ticket, target } => (
                ticket,
                target,
                RelayWork::Udp {
                    session: true,
                    proxy: None,
                },
                (None, None),
            ),
            Response::OpenProxyUdp {
                ticket,
                target,
                source,
                destination,
            } => (
                ticket,
                target,
                RelayWork::Udp {
                    session: true,
                    proxy: Some((source, destination)),
                },
                (None, None),
            ),
            Response::OpenRelay { protocol, work } => {
                target_authority = work.target_authority;
                target_settings = work.target_settings;
                (
                    work.ticket,
                    work.target,
                    work.mode.into(),
                    (Some(protocol), work.compression),
                )
            }
            Response::OpenVersioned {
                protocol,
                work,
                revision: issued,
            } => {
                if issued.revision < 0 || issued.generation.is_nil() {
                    bail!("工作票据配置版本无效");
                }
                revision = Some(issued);
                target_authority = work.target_authority;
                target_settings = work.target_settings;
                (
                    work.ticket,
                    work.target,
                    work.mode.into(),
                    (protocol, work.compression),
                )
            }
            Response::OpenP2p { access_id, target } => {
                if p2p_enabled
                    && tunnel_protocol::validate_target(target).is_ok()
                    && let Ok(permit) = slots.clone().try_acquire_owned()
                {
                    let (config, id) = (config.clone(), id.clone());
                    jobs.spawn(async move {
                        let _permit = permit;
                        if let Err(error) = p2p::provide(&config, &id, access_id, target).await {
                            tracing::debug!(%error, "XTCP 提供端直连已结束");
                        }
                    });
                }
                continue;
            }
            _ => bail!("控制响应无效"),
        };
        let Ok(endpoint) = Endpoint::new(target, target_authority) else {
            tracing::warn!("网关下发的目标地址无效");
            continue;
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let Some(relay) = relay_pool
            .as_ref()
            .and_then(|pool| pool.access(protocol, compression))
        else {
            extensions.logs.record(Event::WorkRelayFailed);
            tracing::warn!(?protocol, ?compression, "客户端未配置所需工作中继入口");
            continue;
        };
        let logs = extensions.logs.clone();
        let trust = target_trust.clone();
        jobs.spawn(async move {
            let _permit = permit;
            let binding = tunnel_protocol::snapshot::WorkBinding { ticket, revision };
            let target = WorkTarget {
                endpoint,
                settings: target_settings,
                trust,
            };
            if let Err(error) = work(&relay, binding, target, action, &logs).await {
                tracing::debug!(%error, "工作连接已结束");
            }
        });
    }
}

enum RelayWork {
    Tcp(Option<ProxyTcp>),
    Udp {
        session: bool,
        proxy: Option<(SocketAddr, SocketAddr)>,
    },
}

impl From<RelayWorkMode> for RelayWork {
    fn from(mode: RelayWorkMode) -> Self {
        match mode {
            RelayWorkMode::Tcp => Self::Tcp(None),
            RelayWorkMode::Udp => Self::Udp {
                session: false,
                proxy: None,
            },
            RelayWorkMode::Datagrams => Self::Udp {
                session: true,
                proxy: None,
            },
            RelayWorkMode::ProxyTcp {
                version,
                source,
                destination,
            } => Self::Tcp(Some(ProxyTcp {
                version,
                source,
                destination,
            })),
            RelayWorkMode::ProxyUdp {
                source,
                destination,
            } => Self::Udp {
                session: true,
                proxy: Some((source, destination)),
            },
        }
    }
}

struct ProxyTcp {
    version: proxy_protocol::Version,
    source: SocketAddr,
    destination: SocketAddr,
}

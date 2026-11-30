#![forbid(unsafe_code)]

//! 设备只处理经过网关认证的工作命令和管理端下发的业务配置。

use anyhow::{Result, bail, ensure};
use std::{future::pending, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    sync::{Semaphore, mpsc, watch},
    task::JoinSet,
    time::{Instant, sleep},
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_pki as pki;
use tunnel_protocol::{
    Kind, Request, Response, device_logs::Event, proxy_protocol, relay_protocol::RelayWorkMode,
};
use tunnel_transport::{self as wire, Socket};

mod device_logs;
mod managed_visitors;
mod p2p;
pub mod plugins;
mod relay_pool;
mod snapshot;
mod udp;
mod visitor;
mod work;
use work::work;

pub use device_logs::{DeviceLogArchive, DeviceLogCapture};
use relay_pool::RelayConnectors;
pub use relay_pool::{MAX_RELAY_POOL_SIZE, RelayOptions};
pub use tunnel_transport::{RelayClientTuning, RelayFeatures, RelayTransportTuning};
pub use visitor::{PrivateVisit, VisitRoute, VisitorListener, visit};

pub struct DeviceExtensionsChannel {
    pub config: watch::Sender<Option<tunnel_protocol::device_extensions::Config>>,
    pub applied: mpsc::Receiver<(uuid::Uuid, String, bool)>,
    pub logs: DeviceLogCapture,
}

pub async fn service(
    config: Config,
    identity: watch::Sender<Arc<ActiveIdentity>>,
    relay: Option<RelayOptions>,
    mut extensions: DeviceExtensionsChannel,
) -> Result<()> {
    let mut jobs = JoinSet::new();
    let slots = Arc::new(Semaphore::new(256));
    loop {
        let old = identity.borrow().clone();
        let relay = relay
            .as_ref()
            .map(|options| options.connect(&old.tls))
            .transpose()?;
        let outcome = control(
            &config,
            &old,
            &slots,
            &mut jobs,
            relay.as_ref(),
            &mut extensions,
            identity.subscribe(),
        )
        .await;
        extensions.config.send_replace(None);
        match outcome {
            Ok(new) => {
                extensions.logs.record(Event::IdentityRotated);
                identity.send_replace(Arc::new(new));
                continue;
            }
            Err(error) => {
                extensions.logs.record(Event::ControlDisconnected);
                tracing::warn!(error = %format_args!("{error:#}"), "控制连接已断开，将重连")
            }
        }
        ensure!(
            identity.borrow().identity.expires_at > pki::now(),
            "设备身份已过期"
        );
        sleep(Duration::from_secs(2)).await;
    }
}

async fn control(
    config: &Config,
    id: &Arc<ActiveIdentity>,
    slots: &Arc<Semaphore>,
    jobs: &mut JoinSet<()>,
    relay: Option<&RelayConnectors>,
    extensions: &mut DeviceExtensionsChannel,
    observed_identity: watch::Receiver<Arc<ActiveIdentity>>,
) -> Result<ActiveIdentity> {
    let p2p_enabled = !id.tls.uses_upstream_proxy();
    let supported_relays = relay.map(|connectors| connectors.protocols);
    let mut socket = wire::connect_control(
        &config.endpoint,
        &id.tls,
        p2p_enabled,
        true,
        supported_relays,
        relay.map(|connectors| connectors.default_compression),
    )
    .await?;
    wire::send(&mut socket, &Request::ControlManaged).await?;
    expect_ready(&mut socket).await?;
    extensions.logs.record(Event::ControlConnected);
    tracing::info!("控制连接已就绪");
    let relay_pool = relay.map(RelayConnectors::start);
    let mut visitors = managed_visitors::ManagedVisitors::new(config, observed_identity);
    let mut rotation: Option<std::pin::Pin<Box<_>>> = None;
    let mut retry_at = Instant::now();
    let mut snapshots = snapshot::LocalSnapshots::default();
    let mut last_runtime = None;
    let mut last_visitor_applied = true;
    loop {
        while jobs.try_join_next().is_some() {}
        // 换证在独立连接进行，签发慢或失败时保持原控制连接正常收发。
        let response = tokio::select! {
            response = wire::receive(&mut socket) => response?,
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
            Response::OpenRelay { protocol, work } => (
                work.ticket,
                work.target,
                work.mode.into(),
                (Some(protocol), work.compression),
            ),
            Response::OpenVersioned {
                protocol,
                work,
                revision: issued,
            } => {
                if issued.revision < 0 || issued.generation.is_nil() {
                    bail!("工作票据配置版本无效");
                }
                revision = Some(issued);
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
        if tunnel_protocol::validate_target(target).is_err() {
            tracing::warn!("网关下发的目标地址无效");
            continue;
        }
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
        jobs.spawn(async move {
            let _permit = permit;
            let binding = tunnel_protocol::snapshot::WorkBinding { ticket, revision };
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

async fn expect_ready(socket: &mut Socket) -> Result<()> {
    match wire::receive(socket).await? {
        Response::Ready => Ok(()),
        Response::Error { message } => bail!("{message}"),
        _ => bail!("服务端未确认就绪"),
    }
}

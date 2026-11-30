#![forbid(unsafe_code)]

//! provider 验证本地目标白名单，visitor 将本地连接封装到业务路径

use anyhow::{Result, bail, ensure};
use std::{collections::HashSet, future::pending, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    net::TcpStream,
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_pki as pki;
use tunnel_protocol::{Kind, Request, Response, proxy_protocol, relay_protocol::RelayWorkMode};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

mod p2p;
pub mod plugins;
mod relay_pool;
mod snapshot;
mod udp;
mod visitor;

pub use relay_pool::{MAX_RELAY_POOL_SIZE, RelayOptions};
use relay_pool::{RelayAccess, RelayConnectors};
pub use tunnel_transport::RelayFeatures;
pub use visitor::{PrivateVisit, VisitRoute, VisitorListener, visit};

pub async fn service(
    config: Config,
    identity: watch::Sender<Arc<ActiveIdentity>>,
    allowed: Vec<SocketAddr>,
    relay: Option<RelayOptions>,
) -> Result<()> {
    let (_tx, rx) = watch::channel(Arc::new(allowed.into_iter().collect()));
    service_with_reload(config, identity, rx, relay, None).await
}

/// 许可更新只影响接下来收到的工作命令，已建立会话继续使用原目标。
pub async fn service_with_reload(
    config: Config,
    identity: watch::Sender<Arc<ActiveIdentity>>,
    allowed: watch::Receiver<Arc<HashSet<SocketAddr>>>,
    relay: Option<RelayOptions>,
    online: Option<watch::Sender<bool>>,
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
            &allowed,
            &slots,
            &mut jobs,
            relay.as_ref(),
            online.as_ref(),
        )
        .await;
        if let Some(online) = &online {
            online.send_replace(false);
        }
        match outcome {
            Ok(new) => {
                identity.send_replace(Arc::new(new));
                continue;
            }
            Err(error) => {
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
    allowed: &watch::Receiver<Arc<HashSet<SocketAddr>>>,
    slots: &Arc<Semaphore>,
    jobs: &mut JoinSet<()>,
    relay: Option<&RelayConnectors>,
    online: Option<&watch::Sender<bool>>,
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
    wire::send(&mut socket, &Request::Control).await?;
    expect_ready(&mut socket).await?;
    tracing::info!("控制连接已就绪");
    let relay_pool = relay.map(RelayConnectors::start);
    if let Some(online) = online {
        online.send_replace(true);
    }
    let mut rotation: Option<std::pin::Pin<Box<_>>> = None;
    let mut retry_at = Instant::now();
    let mut snapshots = snapshot::LocalSnapshots::default();
    loop {
        while jobs.try_join_next().is_some() {}
        // 换证在独立连接进行，签发慢或失败时保持原控制连接正常收发。
        let response = tokio::select! {
            response = wire::receive(&mut socket) => response?,
            renewed = async {
                match &mut rotation {
                    Some(job) => job.await,
                    None => pending().await,
                }
            } => {
                match renewed {
                    Ok(new) => return Ok(new),
                    Err(error) => tracing::warn!(%error, "设备轮换失败，将重试"),
                }
                rotation = None;
                retry_at = Instant::now() + Duration::from_secs(15);
                continue;
            }
        };
        let (ticket, target, action, (protocol, compression)) = match response {
            Response::ConfigSnapshot { message } => {
                let ack = snapshots.confirm(message, &allowed.borrow());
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
                    Kind::Udp => RelayWork::Udp { session: false },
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
                RelayWork::Udp { session: true },
                (None, None),
            ),
            Response::OpenRelay { protocol, work } => (
                work.ticket,
                work.target,
                work.mode.into(),
                (Some(protocol), work.compression),
            ),
            Response::OpenP2p { access_id, target } => {
                if p2p_enabled
                    && allowed.borrow().contains(&target)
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
        if !allowed.borrow().contains(&target) {
            tracing::warn!("目标不在本地许可列表中");
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let Some(relay) = relay_pool
            .as_ref()
            .and_then(|pool| pool.access(protocol, compression))
        else {
            tracing::warn!(?protocol, ?compression, "客户端未配置所需工作中继入口");
            continue;
        };
        jobs.spawn(async move {
            let _permit = permit;
            if let Err(error) = work(&relay, ticket, target, action).await {
                tracing::debug!(%error, "工作连接已结束");
            }
        });
    }
}

enum RelayWork {
    Tcp(Option<ProxyTcp>),
    Udp { session: bool },
}

impl From<RelayWorkMode> for RelayWork {
    fn from(mode: RelayWorkMode) -> Self {
        match mode {
            RelayWorkMode::Tcp => Self::Tcp(None),
            RelayWorkMode::Udp => Self::Udp { session: false },
            RelayWorkMode::Datagrams => Self::Udp { session: true },
            RelayWorkMode::ProxyTcp {
                version,
                source,
                destination,
            } => Self::Tcp(Some(ProxyTcp {
                version,
                source,
                destination,
            })),
        }
    }
}

struct ProxyTcp {
    version: proxy_protocol::Version,
    source: SocketAddr,
    destination: SocketAddr,
}

async fn work(
    relay: &RelayAccess,
    ticket: Uuid,
    target: SocketAddr,
    action: RelayWork,
) -> Result<()> {
    let mut socket = relay.take().await?;
    wire::send(&mut socket, &Request::Bind { ticket }).await?;
    expect_ready(&mut socket).await?;
    match action {
        RelayWork::Tcp(proxy) => {
            let tcp = match timeout(Duration::from_secs(5), open_tcp_target(target, proxy)).await {
                Ok(Ok(tcp)) => tcp,
                _ => {
                    return wire::send(
                        &mut socket,
                        &Response::Error {
                            message: "目标连接失败".into(),
                        },
                    )
                    .await;
                }
            };
            wire::send(&mut socket, &Response::Ready).await?;
            wire::tcp_bridge(socket, tcp).await
        }
        RelayWork::Udp { session } => udp::provide(socket, target, session).await,
    }
}

async fn open_tcp_target(target: SocketAddr, proxy: Option<ProxyTcp>) -> Result<TcpStream> {
    let header = proxy
        .map(|metadata| {
            proxy_protocol::encode(
                metadata.version,
                Kind::Tcp,
                metadata.source,
                metadata.destination,
            )
        })
        .transpose()?;
    let mut tcp = TcpStream::connect(target).await?;
    wire::tune_tcp(&tcp);
    if let Some(header) = header {
        // 先完整写入协议头，随后才通知网关开始转发业务数据。
        tcp.write_all(header.as_ref()).await?;
    }
    Ok(tcp)
}

async fn expect_ready(socket: &mut Socket) -> Result<()> {
    match wire::receive(socket).await? {
        Response::Ready => Ok(()),
        Response::Error { message } => bail!("{message}"),
        _ => bail!("服务端未确认就绪"),
    }
}

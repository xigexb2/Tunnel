//! 原生 UDP 保留来源和报文边界，每个来源使用独立的工作连接。

use super::Route;
use crate::relay::{Activity, FlowQuota, lifetime};
use anyhow::{Result, bail};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{Semaphore, mpsc, watch},
    task::{Id, JoinSet},
    time::timeout,
};
use tunnel_protocol::{
    Kind,
    frame::{Frame, MAX_UDP},
    proxy_protocol,
};
use tunnel_storage::UdpPolicy;
use tunnel_transport as wire;

const PER_PORT_PEERS: usize = 128;
const PEER_QUEUE: usize = 4;
const MAX_CREDIT: usize = 512 * 1024;
const RESPONSE_MULTIPLIER: usize = 16;
const HEADER_BUDGET: usize = 48;

struct Peer {
    task: Id,
    queue: mpsc::Sender<Vec<u8>>,
    revoked: watch::Receiver<()>,
}

pub(super) async fn run(
    listener: UdpSocket,
    mut route: watch::Receiver<Arc<Route>>,
    slots: Arc<Semaphore>,
) {
    let listener = Arc::new(listener);
    let mut peers = HashMap::<SocketAddr, Peer>::new();
    let mut tasks = JoinSet::new();
    let mut buffer = vec![0; u16::MAX as usize];
    loop {
        tokio::select! {
            biased;
            changed = route.changed() => if changed.is_err() { break; },
            Some(result) = tasks.join_next_with_id() => match result {
                Ok((id, peer)) => {
                    if peers.get(&peer).is_some_and(|entry| entry.task == id) {
                        peers.remove(&peer);
                    }
                }
                Err(error) => {
                    peers.retain(|_, entry| entry.task != error.id());
                    tracing::error!(%error, "原生 UDP 会话任务异常退出");
                }
            },
            packet = listener.recv_from(&mut buffer) => {
                let (len, peer) = match packet {
                    Ok(packet) => packet,
                    Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused) => continue,
                    Err(error) => {
                        tracing::error!(%error, "原生 UDP 监听退出");
                        break;
                    }
                };
                if len > MAX_UDP || peer.port() == 0 || peer.ip().is_multicast() {
                    continue;
                }
                // 来源判定、取消信号与新会话共享同一代路由
                let current = route.borrow().clone();
                if !current.allows_peer(peer.ip(), tunnel_storage::SecurityProtocol::Udp) {
                    continue;
                }
                if current.mapping.proxy_protocol.is_some() &&
                    len > MAX_UDP - proxy_protocol::MAX_UDP_HEADER_LEN {
                    continue;
                }
                // 已撤销的会话不能接收新规则允许的首包。
                if let Some(entry) = peers.get(&peer).filter(|entry| {
                    matches!(entry.revoked.has_changed(), Ok(false))
                }) {
                    match entry.queue.try_reserve() {
                        Ok(slot) => {
                            slot.send(Frame::Datagram(&buffer[..len]).encode());
                            continue;
                        }
                        Err(mpsc::error::TrySendError::Full(())) => continue,
                        Err(mpsc::error::TrySendError::Closed(())) => {}
                    }
                }
                peers.remove(&peer);
                if tasks.len() >= PER_PORT_PEERS {
                    continue;
                }
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                let (queue, receiver) = mpsc::channel(PEER_QUEUE);
                if queue.try_send(Frame::Datagram(&buffer[..len]).encode()).is_err() {
                    continue;
                }
                let socket = listener.clone();
                let revoked = current.revoked.clone();
                let task = tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = forward(&socket, peer, current, receiver).await {
                        tracing::debug!(%error, "原生 UDP 会话已结束");
                    }
                    peer
                });
                peers.insert(peer, Peer { task: task.id(), queue, revoked });
            }
        }
    }
    // 先结束持有套接字的会话，再允许管理端复用此端口。
    tasks.shutdown().await;
}

async fn forward(
    listener: &UdpSocket,
    peer: SocketAddr,
    route: Arc<Route>,
    mut queue: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let mut revoked = route.revoked.clone();
    tokio::select! {
        biased;
        _ = revoked.changed() => Ok(()),
        result = async {
            route.admit_user(peer.ip()).await?;
            let quota = route.state.route_quota(&route.owner, &route.mapping.path).await;
            if let Some(reason) = quota.as_ref().and_then(|quota| quota.new_rejection()) {
                bail!(reason);
            }
            let quota = FlowQuota::new(quota.as_deref(), &route.state.db);
            match route.mapping.udp_policy {
                Some(policy) => forward_queries(listener, peer, &route, policy, &mut queue, quota).await,
                None => forward_session(listener, peer, &route, &mut queue, quota).await,
            }
        } => result,
    }
}

async fn forward_session(
    listener: &UdpSocket,
    peer: SocketAddr,
    route: &Route,
    queue: &mut mpsc::Receiver<Vec<u8>>,
    quota: FlowQuota<'_>,
) -> Result<()> {
    let (bound, member) = open_work(route, listener, peer, None).await?;
    let provider = route.backends.provider(route, member);
    let (defaults, device) = member_resources(route, provider).await;
    let mut bandwidth = route.bandwidth.connection_with_defaults(Some(&defaults));
    let (mut out, mut input) = wire::split(bound.socket);
    let metrics = route.metrics(&device);
    let _active = metrics.route.track_session();
    let _udp = metrics.account.track_udp();
    let activity = Activity::new();
    let budget = AtomicUsize::new(0);
    let upload = async {
        while let Some(raw) = queue.recv().await {
            let len = raw.len() - 1;
            if !bandwidth.ingress.try_acquire(len as u64) {
                continue;
            }
            // 只使用本来源已收到的请求获得回包额度，同时限制额度累积。
            budget
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |credit| {
                    Some((credit + (len + HEADER_BUDGET) * RESPONSE_MULTIPLIER).min(MAX_CREDIT))
                })
                .ok();
            quota.take(len, true).await?;
            wire::write_data(&mut out, raw).await?;
            metrics.record(len, true, true);
            activity.mark();
        }
        Ok(())
    };
    let download = async {
        while let Some(raw) = wire::read_data(&mut input).await? {
            let Frame::Datagram(bytes) = Frame::decode(&raw)? else {
                bail!("原生 UDP 入口收到不匹配的数据帧");
            };
            if budget
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |credit| {
                    credit.checked_sub(bytes.len() + HEADER_BUDGET)
                })
                .is_err()
            {
                continue;
            }
            if !bandwidth.egress.try_acquire(bytes.len() as u64) {
                continue;
            }
            quota.take(bytes.len(), false).await?;
            listener.send_to(bytes, peer).await?;
            metrics.record(bytes.len(), true, false);
            activity.mark();
        }
        Ok(())
    };
    timeout(lifetime(bound.expires), async {
        tokio::select! {
            biased;
            _ = bound.device_use.cancelled() => Ok(()),
            result = upload => result,
            result = download => result,
            _ = activity.idle() => Ok(()),
        }
    })
    .await?
}

async fn open_work(
    route: &Route,
    listener: &UdpSocket,
    peer: SocketAddr,
    preferred: Option<usize>,
) -> Result<(tunnel_session::Bound, usize)> {
    let addresses = if route.mapping.proxy_protocol.is_some() {
        let local = listener.local_addr()?;
        anyhow::ensure!(
            !local.ip().is_unspecified(),
            "UDP PROXY v2 需要确定的监听地址"
        );
        Some((peer, local))
    } else {
        None
    };
    route
        .backends
        .dial(route, Kind::Udp, addresses, preferred)
        .await
        .inspect_err(|_| route.traffic.record_failed_attempt())
}

async fn member_resources(
    route: &Route,
    provider: &str,
) -> (
    Arc<wire::bandwidth::ProviderBandwidth>,
    Arc<tunnel_session::Traffic>,
) {
    let device = if provider == route.mapping.provider {
        route.device_traffic.clone()
    } else {
        route
            .state
            .history
            .device_traffic(&route.owner, provider)
            .await
    };
    (route.state.provider_bandwidth(provider).await, device)
}

async fn forward_queries(
    listener: &UdpSocket,
    peer: SocketAddr,
    route: &Route,
    policy: UdpPolicy,
    queue: &mut mpsc::Receiver<Vec<u8>>,
    quota: FlowQuota<'_>,
) -> Result<()> {
    // 每条请求使用独立目标套接字，迟到响应不会被计入下一条请求。
    let mut defaults = Vec::with_capacity(route.backends.extra().len() + 1);
    for index in 0..=route.backends.extra().len() {
        let provider = route.backends.provider(route, index);
        defaults.push(route.state.provider_bandwidth(provider).await);
    }
    let mut bandwidths: Vec<_> = defaults
        .iter()
        .map(|default| route.bandwidth.connection_with_defaults(Some(default)))
        .collect();
    let grouped = bandwidths.len() > 1;
    let mut current = 0;
    let mut preferred = None;
    let mut device = route.device_traffic.clone();
    while let Ok(Some(raw)) = timeout(Duration::from_secs(60), queue.recv()).await {
        let len = raw.len() - 1;
        if !grouped && !bandwidths[0].ingress.try_acquire(len as u64) {
            continue;
        }
        let (bound, member) = open_work(route, listener, peer, preferred).await?;
        if grouped && !bandwidths[member].ingress.try_acquire(len as u64) {
            continue;
        }
        preferred = Some(member);
        if current != member {
            let provider = route.backends.provider(route, member);
            device = route
                .state
                .history
                .device_traffic(&route.owner, provider)
                .await;
            current = member;
        }
        let bandwidth = &mut bandwidths[member];
        let ttl = lifetime(bound.expires);
        if ttl.is_zero() {
            return Ok(());
        }
        let (mut out, mut input) = wire::split(bound.socket);
        let metrics = route.metrics(&device);
        let _active = metrics.route.track_session();
        let _udp = metrics.account.track_udp();
        quota.take(len, true).await?;
        tokio::select! {
            biased;
            _ = bound.device_use.cancelled() => return Ok(()),
            result = timeout(ttl, wire::write_data(&mut out, raw)) => result??,
        }
        metrics.record(len, true, true);
        if policy.responses == 0 || policy.timeout_ms == 0 {
            continue;
        }

        let mut credit = ((len + HEADER_BUDGET) * RESPONSE_MULTIPLIER).min(MAX_CREDIT);
        let window = Duration::from_millis(u64::from(policy.timeout_ms)).min(ttl);
        let download = async {
            for _ in 0..policy.responses {
                let Some(raw) = wire::read_data(&mut input).await? else {
                    break;
                };
                let Frame::Datagram(bytes) = Frame::decode(&raw)? else {
                    bail!("原生 UDP 入口收到不匹配的数据帧");
                };
                if let Some(remaining) = credit.checked_sub(bytes.len() + HEADER_BUDGET) {
                    if !bandwidth.egress.try_acquire(bytes.len() as u64) {
                        continue;
                    }
                    quota.take(bytes.len(), false).await?;
                    listener.send_to(bytes, peer).await?;
                    credit = remaining;
                    metrics.record(bytes.len(), true, false);
                }
            }
            Ok(())
        };
        let response = tokio::select! {
            biased;
            _ = bound.device_use.cancelled() => return Ok(()),
            result = timeout(window, download) => result,
        };
        if let Ok(result) = response {
            result?;
        }
    }
    Ok(())
}

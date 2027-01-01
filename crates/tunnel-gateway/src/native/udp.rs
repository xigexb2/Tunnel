//! 原生 UDP 保留来源和报文边界，每个来源使用独立的工作连接。

use super::Route;
use crate::{
    admission,
    direct::Backend,
    relay::{Activity, FlowQuota},
};
use anyhow::{Result, bail};
use std::{
    collections::HashMap,
    io,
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
};
use tunnel_protocol::{
    frame::{Frame, MAX_UDP},
    proxy_protocol,
};
use tunnel_session::{ActiveLink, ActiveLinkKind, ActiveLinkMetadata};
use tunnel_storage::{AccessAction, SecurityProtocol};
use tunnel_transport as wire;

mod queries;
mod upstream;
use queries::forward_queries;
use wire::udp_packet::Flow;
pub(super) use wire::udp_packet::PacketSocket;

const PER_PORT_PEERS: usize = 128;
const PEER_QUEUE: usize = 4;
/// 单个 UDP 来源能累积的最大回包字节额度。
pub(crate) const MAX_CREDIT: usize = 512 * 1024;
/// 每个请求允许的最大回包倍数。
pub(crate) const RESPONSE_MULTIPLIER: usize = 16;
/// 每个数据报计入额度的 IP 和 UDP 包头字节数。
pub(crate) const HEADER_BUDGET: usize = 48;

struct Peer {
    task: Id,
    queue: mpsc::Sender<Vec<u8>>,
    revoked: watch::Receiver<()>,
}

pub(super) async fn run(
    listener: PacketSocket,
    mut route: watch::Receiver<Arc<Route>>,
    slots: Arc<Semaphore>,
) {
    let listener = Arc::new(listener);
    let mut peers = HashMap::<Flow, Peer>::new();
    let mut last_denied: Option<(Flow, std::time::Instant)> = None;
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
            packet = listener.recv(&mut buffer) => {
                let (len, flow) = match packet {
                    Ok(packet) => packet,
                    Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused | io::ErrorKind::InvalidData) => continue,
                    Err(error) => {
                        tracing::error!(%error, "原生 UDP 监听退出");
                        break;
                    }
                };
                let peer = flow.peer;
                if len > MAX_UDP || peer.port() == 0 || peer.ip().is_multicast() {
                    continue;
                }
                // 来源判定、取消信号与新会话共享同一代路由
                let current = route.borrow().clone();
                let decision = current.decision(peer, SecurityProtocol::Udp);
                if let Some(hit) = decision.as_ref().filter(|hit| hit.action == AccessAction::Deny) {
                    // 同一来源连续发送被拒绝的数据报时，每秒只展示一次。
                    if last_denied.is_none_or(|(old, at)| old != flow || at.elapsed() >= Duration::from_secs(1)) {
                        current.log_decision(peer, SecurityProtocol::Udp, Some(hit));
                        last_denied = Some((flow, std::time::Instant::now()));
                    }
                    let (_, rule) = hit.result();
                    current.state.active_links.record_blocked(
                        ActiveLinkMetadata {
                            owner: current.owner.to_string(),
                            path: current.mapping.path.clone(),
                            kind: ActiveLinkKind::NativeUdp,
                            transport: None,
                            peer: Some(peer),
                            provider: None,
                            visitor: None,
                            target: Some(current.mapping.target.clone()),
                            security_rule: None,
                            public_route: false,
                    endpoint_id: None,
                    endpoint_path: None,
                            can_limit: true,
                        },
                        rule.map(|index| format!("index:{index}")),
                    );
                    continue;
                }
                if current.mapping.proxy_protocol.is_some()
                    && (flow.local.ip().is_unspecified() || len > MAX_UDP - proxy_protocol::MAX_UDP_HEADER_LEN)
                {
                    continue;
                }
                // 已撤销的会话不能接收新规则允许的首包。
                if let Some(entry) = peers.get(&flow).filter(|entry| {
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
                peers.remove(&flow);
                current.log_decision(peer, SecurityProtocol::Udp, decision.as_ref());
                if tasks.len() >= PER_PORT_PEERS {
                    continue;
                }
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                let capacity = if current.mapping.business_protocols.is_empty() {
                    PEER_QUEUE
                } else {
                    admission::MAX_DATAGRAMS
                };
                let (queue, receiver) = mpsc::channel(capacity);
                if queue.try_send(Frame::Datagram(&buffer[..len]).encode()).is_err() {
                    continue;
                }
                let socket = listener.clone();
                let revoked = current.revoked.clone();
                let task = tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = forward(&socket, flow, current, receiver).await {
                        tracing::debug!(%error, "原生 UDP 会话已结束");
                    }
                    flow
                });
                peers.insert(flow, Peer { task: task.id(), queue, revoked });
            }
        }
    }
    // 先结束持有套接字的会话，再允许管理端复用此端口。
    tasks.shutdown().await;
}

async fn forward(
    listener: &PacketSocket,
    flow: Flow,
    route: Arc<Route>,
    mut queue: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let mut revoked = route.revoked.clone();
    // 租约必须覆盖整个 UDP 来源会话，不能只覆盖首个报文的接纳阶段。
    // 否则来源配额在会话启动后立即释放，持续发送的来源可以绕过上限。
    let _connection_lease = route
        .connection_quota
        .try_acquire(flow.peer.ip())
        .ok_or_else(|| anyhow::anyhow!("映射连接或来源配额已满"))?;
    tokio::select! {
        biased;
        _ = revoked.changed() => Ok(()),
        result = async {
            let pending = admission::read_udp(&mut queue, &route.mapping.business_protocols).await?;
            route.admit_user(flow.peer.ip()).await?;
            let quota = route.state.route_quota(&route.owner, &route.mapping.path).await;
            if let Some(reason) = quota.as_ref().and_then(|quota| quota.new_rejection()) {
                bail!(reason);
            }
            let quota = FlowQuota::new(quota.as_deref(), &route.state.db);
            match route.mapping.udp_policy {
                Some(policy) => forward_queries(listener, flow, &route, policy, &mut queue, quota).await,
                None => forward_session(listener, flow, &route, &mut queue, quota, pending).await,
            }
        } => result,
    }
}

async fn forward_session(
    listener: &PacketSocket,
    flow: Flow,
    route: &Route,
    queue: &mut mpsc::Receiver<Vec<u8>>,
    quota: FlowQuota<'_>,
    pending: Vec<Vec<u8>>,
) -> Result<()> {
    let security_rule = route.udp_rule(flow.peer);
    let (bound, member) = open_work(route, flow, None).await?;
    let provider = route.backends.provider(route, member);
    let defaults = route.provider_limits(member).await;
    let attribution = route.relay_traffic(member, bound.generation()).await;
    let link = route.state.active_links.register(ActiveLinkMetadata {
        owner: route.owner.to_string(),
        path: route.mapping.path.clone(),
        kind: ActiveLinkKind::NativeUdp,
        transport: bound.transport(),
        peer: Some(flow.peer),
        provider: Some(provider.into()),
        visitor: None,
        target: Some(route.mapping.target.clone()),
        security_rule: security_rule.map(|index| format!("index:{index}")),
        public_route: false,
        endpoint_id: None,
        endpoint_path: None,
        can_limit: true,
    });
    link.as_ref().map(ActiveLink::establish);
    let mut bandwidth = route.bandwidth.connection_with_override(
        defaults.as_deref(),
        link.as_ref().map(ActiveLink::bandwidth),
    );
    let (mut out, mut input, lease) = upstream::split(bound, flow, route.mapping.proxy_protocol)?;
    let metrics = route.metrics(&attribution).with_link(link.as_ref());
    let _active = metrics.route.track_session();
    let _udp = metrics.account.track_udp();
    let activity = Activity::new();
    let idle = async {
        if provider == tunnel_storage::SERVER_PROVIDER
            && let Some(ms) = route.mapping.target_idle_ms
        {
            activity.idle_after(Duration::from_millis(ms.into())).await;
        } else {
            let ms = route.mapping.target_settings().idle_ms();
            activity
                .idle_at_least(Duration::from_millis(ms.into()))
                .await;
        }
    };
    let budget = AtomicUsize::new(0);
    let upload = async {
        let mut pending = pending.into_iter();
        loop {
            // 按接收顺序回放完整数据报，保持原有流量配额和响应预算。
            let raw = match pending.next() {
                Some(raw) => raw,
                None => match queue.recv().await {
                    Some(raw) => raw,
                    None => break,
                },
            };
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
            out.send(raw).await?;
            metrics.record(len, true, true);
            activity.mark();
        }
        Ok(())
    };
    let download = async {
        while let Some(bytes) = input.recv().await? {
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
            listener.send(bytes, flow).await?;
            metrics.record(bytes.len(), true, false);
            activity.mark();
        }
        Ok(())
    };
    tokio::select! {
        biased;
        _ = ActiveLink::wait_closed(link.as_ref()) => Ok(()),
        _ = lease.cancelled() => Ok(()),
        result = upload => result,
        result = download => result,
        _ = idle => Ok(()),
    }
}

async fn open_work(
    route: &Route,
    flow: Flow,
    preferred: Option<usize>,
) -> Result<(Backend<UdpSocket>, usize)> {
    let addresses = (route.mapping.proxy_protocol.is_some()
        || route
            .mapping
            .target_adapter
            .as_ref()
            .is_some_and(|adapter| adapter.uses_source()))
    .then_some((flow.peer, flow.local));
    route
        .backends
        .dial(route, addresses, preferred)
        .await
        .inspect_err(|_| route.traffic.record_failed_attempt())
}

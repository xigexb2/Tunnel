//! UDP 提供端保留目标套接字，访问端按本地源地址复用转发会话。

use super::{VisitRoute, audit};
use anyhow::{Result, bail, ensure};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    task::{Id, JoinSet},
    time::{Instant, sleep},
};
use tunnel_device_identity::ActiveIdentity;
use tunnel_protocol::{
    Kind, Response,
    frame::{Frame, MAX_UDP},
    proxy_protocol,
};
use tunnel_transport::{self as wire, Socket};

const BUFFER_SIZE: usize = u16::MAX as usize;
const MAX_PEERS: usize = 256;
const QUEUE_DEPTH: usize = 16;
const RELAY_UDP_IDLE: Duration = Duration::from_secs(60);

fn payload(raw: &[u8]) -> Result<&[u8]> {
    let Frame::Datagram(bytes) = Frame::decode(raw)? else {
        bail!("期望 UDP 数据报");
    };
    Ok(bytes)
}

pub(super) async fn provide(
    socket: Socket,
    target: SocketAddr,
    proxy: Option<(SocketAddr, SocketAddr)>,
    target_idle_ms: Option<u32>,
) -> Result<()> {
    let header = proxy
        .map(|(source, destination)| {
            proxy_protocol::encode(proxy_protocol::Version::V2, Kind::Udp, source, destination)
        })
        .transpose()?;
    let udp = UdpSocket::bind(if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    udp.connect(target).await?;
    let mut socket = socket;
    wire::send(&mut socket, &Response::Ready).await?;
    let (mut out, mut input) = wire::split(socket);
    let mut buffer = vec![0; BUFFER_SIZE];
    let started = Instant::now();
    let last_activity_ms = AtomicU64::new(0);
    let idle = target_idle_ms
        .map(|value| Duration::from_millis(u64::from(value)))
        .unwrap_or(RELAY_UDP_IDLE)
        .max(RELAY_UDP_IDLE);
    let mark_activity = || {
        last_activity_ms.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
    };

    let send = async {
        let mut packet = Vec::new();
        while let Some(raw) = wire::read_data(&mut input).await? {
            let payload = payload(&raw)?;
            if let Some(header) = &header {
                let header = header.as_ref();
                ensure!(
                    payload.len() + header.len() <= MAX_UDP,
                    "UDP PROXY 数据报超长"
                );
                packet.clear();
                packet.extend_from_slice(header);
                packet.extend_from_slice(payload);
                udp.send(&packet).await?;
            } else {
                udp.send(payload).await?;
            }
            mark_activity();
        }
        Ok(())
    };
    let receive = async {
        loop {
            let len = udp.recv(&mut buffer).await?;
            if len <= MAX_UDP {
                wire::write_data(&mut out, Frame::Datagram(&buffer[..len]).encode()).await?;
                mark_activity();
            }
        }
    };
    // 中继没有及时交付关闭信号时，提供端仍按双向业务活动回收套接字与工作槽。
    let wait_for_idle = async {
        let mut remaining = idle;
        loop {
            sleep(remaining).await;
            let last_activity = Duration::from_millis(last_activity_ms.load(Ordering::Relaxed));
            remaining = idle.saturating_sub(started.elapsed().saturating_sub(last_activity));
            if remaining.is_zero() {
                break;
            }
        }
    };
    tokio::select! {
        result = send => result,
        result = receive => result,
        _ = wait_for_idle => Ok(()),
    }
}

struct Peer {
    task: Id,
    queue: mpsc::Sender<Vec<u8>>,
}

/// 监听仍绑定原端口时，先结束旧路由下的会话，再允许新数据报使用最新配置。
async fn apply_route(
    route: &mut watch::Receiver<Arc<VisitRoute>>,
    applied: &mut Arc<VisitRoute>,
    peers: &mut HashMap<SocketAddr, Peer>,
    tasks: &mut JoinSet<SocketAddr>,
) {
    let latest = route.borrow_and_update().clone();
    if !applied.same_scope(&latest) {
        peers.clear();
        tasks.shutdown().await;
    }
    *applied = latest;
}

pub(super) async fn visit(
    listener: UdpSocket,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
    mut route: watch::Receiver<Arc<VisitRoute>>,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<()> {
    let listener = Arc::new(listener);
    let listen = listener.local_addr()?;
    audit::success(
        "client",
        &route.borrow().endpoint,
        "visitor.listen",
        &format!("protocol=udp listen={listen}"),
    );
    let mut applied = route.borrow().clone();
    let mut peers = HashMap::<SocketAddr, Peer>::new();
    let mut tasks = JoinSet::new();
    let mut buffer = vec![0; BUFFER_SIZE];
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => {
                tasks.shutdown().await;
                return Ok(());
            }
            changed = route.changed() => {
                if changed.is_err() {
                    tasks.shutdown().await;
                    return Ok(());
                }
                apply_route(&mut route, &mut applied, &mut peers, &mut tasks).await;
            }
            Some(finished) = tasks.join_next_with_id() => match finished {
                Ok((id, peer)) => {
                    if peers.get(&peer).is_some_and(|slot| slot.task == id) {
                        peers.remove(&peer);
                    }
                }
                Err(error) => {
                    peers.retain(|_, slot| slot.task != error.id());
                    audit::failure(
                        "client",
                        &applied.endpoint,
                        "visitor.forward",
                        "failure",
                        &format!("protocol=udp task_exit error={error}"),
                    );
                }
            },
            received = listener.recv_from(&mut buffer) => {
                let (len, peer) = match received {
                    Ok(packet) => packet,
                    // Windows 可能在监听套接字上报告前一次回包的 ICMP 错误。
                    Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused) => continue,
                    Err(error) => return Err(error.into()),
                };
                if len > MAX_UDP {
                    continue;
                }
                // 检查变更后到实际收到报文之间，控制任务可能刚好更新了路由。
                match route.has_changed() {
                    Ok(true) => apply_route(&mut route, &mut applied, &mut peers, &mut tasks).await,
                    Ok(false) => {}
                    Err(_) => {
                        tasks.shutdown().await;
                        return Ok(());
                    }
                }
                if let Some(slot) = peers.get(&peer) {
                    // 队列满时丢弃此数据报，避免一个来源阻塞其它来源。
                    match slot.queue.try_reserve() {
                        Ok(permit) => {
                            permit.send(Frame::Datagram(&buffer[..len]).encode());
                            continue;
                        }
                        Err(mpsc::error::TrySendError::Full(())) => continue,
                        Err(mpsc::error::TrySendError::Closed(())) => {}
                    }
                    peers.remove(&peer);
                }
                if tasks.len() >= MAX_PEERS {
                    continue;
                }
                let first = Frame::Datagram(&buffer[..len]).encode();
                let (queue, recv) = mpsc::channel(QUEUE_DEPTH);
                let (route, identity, listener) =
                    (applied.clone(), identity.clone(), listener.clone());
                let task = tasks.spawn(async move {
                    if let Err(error) = forward(&identity, &route, &listener, peer, first, recv).await {
                        audit::failure(
                            "client",
                            &route.endpoint,
                            "visitor.forward",
                            "failure",
                            &format!("protocol=udp peer={peer} error={error:#}"),
                        );
                    }
                    peer
                });
                peers.insert(peer, Peer { task: task.id(), queue });
            }

        }
    }
}

async fn forward(
    identity: &watch::Receiver<Arc<ActiveIdentity>>,
    route: &VisitRoute,
    listener: &UdpSocket,
    peer: SocketAddr,
    datagram: Vec<u8>,
    mut queue: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let id = identity.borrow().clone();
    let request = route.request(peer);
    let mut socket =
        wire::connect_visitor(&route.endpoint, &route.path, &id.tls, true, &request).await?;
    wire::send(&mut socket, &request).await?;
    match wire::receive(&mut socket).await? {
        Response::ReadyDatagrams => {}
        Response::Error { message } => bail!("{message}"),
        _ => bail!("服务端未确认 UDP 会话就绪"),
    }
    let (mut out, mut input) = wire::split(socket);
    wire::write_data(&mut out, datagram).await?;
    let upload = async {
        while let Some(next) = queue.recv().await {
            wire::write_data(&mut out, next).await?;
        }
        Ok(())
    };
    let download = async {
        while let Some(raw) = wire::read_data(&mut input).await? {
            listener.send_to(payload(&raw)?, peer).await?;
        }
        Ok(())
    };
    tokio::select! {
        result = upload => result,
        result = download => result,
    }
}

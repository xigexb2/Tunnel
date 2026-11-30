//! UDP 提供端保留目标套接字，访问端按本地源地址复用转发会话。

use super::VisitRoute;
use anyhow::{Context, Result, bail, ensure};
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    task::{Id, JoinSet},
    time::timeout,
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::{
    Kind, Response,
    frame::{Frame, MAX_UDP},
    proxy_protocol,
};
use tunnel_transport::{self as wire, Socket};

const BUFFER_SIZE: usize = u16::MAX as usize;
const MAX_PEERS: usize = 256;
const QUEUE_DEPTH: usize = 16;
const LEGACY_REPLY: Duration = Duration::from_secs(8);
const LEGACY_PEER_IDLE: Duration = Duration::from_secs(60);

fn payload(raw: &[u8]) -> Result<&[u8]> {
    let Frame::Datagram(bytes) = Frame::decode(raw)? else {
        bail!("期望 UDP 数据报");
    };
    Ok(bytes)
}

pub(super) async fn provide(
    socket: Socket,
    target: SocketAddr,
    session: bool,
    proxy: Option<(SocketAddr, SocketAddr)>,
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

    if !session {
        let raw = timeout(LEGACY_REPLY, wire::read_data(&mut input))
            .await??
            .context("等待数据报时通道关闭")?;
        udp.send(payload(&raw)?).await?;
        let len = timeout(LEGACY_REPLY, udp.recv(&mut buffer)).await??;
        ensure!(len <= MAX_UDP, "目标数据报超长");
        return wire::write_data(&mut out, Frame::Datagram(&buffer[..len]).encode()).await;
    }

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
        }
        Ok(())
    };
    let receive = async {
        loop {
            let len = udp.recv(&mut buffer).await?;
            if len <= MAX_UDP {
                wire::write_data(&mut out, Frame::Datagram(&buffer[..len]).encode()).await?;
            }
        }
    };
    tokio::select! {
        result = send => result,
        result = receive => result,
    }
}

struct Peer {
    task: Id,
    queue: mpsc::Sender<Vec<u8>>,
}

pub(super) async fn visit(
    listener: UdpSocket,
    config: Config,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
    mut route: watch::Receiver<Arc<VisitRoute>>,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<()> {
    let listener = Arc::new(listener);
    tracing::info!(addr = %listener.local_addr()?, "本地 UDP 访问端口已就绪");
    let config = Arc::new(config);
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
                let latest = route.borrow_and_update().clone();
                if !applied.same_scope(&latest) {
                    peers.clear();
                    tasks.shutdown().await;
                }
                applied = latest;
            }
            Some(finished) = tasks.join_next_with_id() => match finished {
                Ok((id, peer)) => {
                    if peers.get(&peer).is_some_and(|slot| slot.task == id) {
                        peers.remove(&peer);
                    }
                }
                Err(error) => {
                    peers.retain(|_, slot| slot.task != error.id());
                    tracing::error!(%error, "UDP 访问任务异常退出");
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
                    (route.borrow().clone(), identity.clone(), listener.clone());
                let config = config.clone();
                let task = tasks.spawn(async move {
                    if let Err(error) = forward(&config, &identity, &route, &listener, peer, first, recv).await {
                        tracing::debug!(%error, "UDP 访问已结束");
                    }
                    peer
                });
                peers.insert(peer, Peer { task: task.id(), queue });
            }

        }
    }
}

async fn forward(
    config: &Config,
    identity: &watch::Receiver<Arc<ActiveIdentity>>,
    route: &VisitRoute,
    listener: &UdpSocket,
    peer: SocketAddr,
    mut datagram: Vec<u8>,
    mut queue: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    loop {
        let id = identity.borrow().clone();
        let request = route.request(Kind::Udp)?;
        let mut socket = wire::connect_visitor(
            route.endpoint(&config.endpoint),
            &route.path,
            &id.tls,
            true,
            &request,
        )
        .await?;
        wire::send(&mut socket, &request).await?;
        let session = match wire::receive(&mut socket).await? {
            Response::ReadyDatagrams => true,
            Response::Ready => false,
            Response::Error { message } => bail!("{message}"),
            _ => bail!("服务端未确认 UDP 映射就绪"),
        };
        let (mut out, mut input) = wire::split(socket);
        wire::write_data(&mut out, datagram).await?;
        if session {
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
            return tokio::select! {
                result = upload => result,
                result = download => result,
            };
        }
        let raw = timeout(LEGACY_REPLY, wire::read_data(&mut input))
            .await??
            .context("未收到响应数据报")?;
        listener.send_to(payload(&raw)?, peer).await?;
        // 旧端仅支持一次往返。保留来源队列，避免回包与下一次入队竞争。
        match timeout(LEGACY_PEER_IDLE, queue.recv()).await {
            Ok(Some(next)) => datagram = next,
            Err(_) => return Ok(()),
            Ok(None) => return Ok(()),
        }
    }
}

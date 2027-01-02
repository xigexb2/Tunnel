//! Endpoint 数据报入口。每个来源地址独立建立有界的 UDP 业务会话。

use anyhow::{Result, bail};
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot, watch},
    task::{Id, JoinSet},
    time::timeout,
};
use tunnel_device_identity::ActiveIdentity;
use tunnel_protocol::{
    Request, Response,
    endpoint_ingress::{Kind, Route},
    frame::{Frame, MAX_UDP},
};
use tunnel_transport as wire;

use crate::security::EndpointSecurity;

/// 每个 UDP 入口允许的并发来源总数。
const MAX_PEERS: usize = 256;
/// 单一来源的待发送数据报上限。
const QUEUE_DEPTH: usize = 16;
/// 业务中继连接与授权确认的总超时。
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// 限制单条 UDP 会话持有转发资源的最长时间。
const MAX_SESSION_DURATION: Duration = Duration::from_secs(300);

/// HTTP/3 和 QUIC 由独立协议栈处理，仅原生 UDP 使用数据报帧。
pub(super) fn is_datagram(kind: Kind) -> bool {
    matches!(kind, Kind::Udp)
}

struct Peer {
    task: Id,
    queue: mpsc::Sender<Vec<u8>>,
}

/// 按来源复用已授权会话，新会话从监听的授权通道读取最新编号。
pub(super) async fn serve(
    listener: UdpSocket,
    route: Route,
    grant: watch::Receiver<uuid::Uuid>,
    gateway_endpoint: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
    security: EndpointSecurity,
    mut stopped: oneshot::Receiver<()>,
) -> Result<()> {
    let listener = Arc::new(listener);
    let mut peers = HashMap::<SocketAddr, Peer>::new();
    let mut tasks = JoinSet::new();
    // 先接收完整数据报再判定上限，避免截断后把原始超长报文误作有效载荷。
    let mut buffer = vec![0; u16::MAX as usize];
    loop {
        tokio::select! {
            biased;
            _ = &mut stopped => {
                tasks.shutdown().await;
                return Ok(());
            },
            Some(result) = tasks.join_next_with_id() => {
                match result {
                    Ok((id, peer)) => {
                        if peers.get(&peer).is_some_and(|slot| slot.task == id) {
                            peers.remove(&peer);
                        }
                    }
                    Err(error) => {
                        peers.retain(|_, slot| slot.task != error.id());
                        tracing::debug!(%error, "Endpoint UDP 业务会话退出");
                    }
                }
            },
            received = listener.recv_from(&mut buffer) => {
                let (len, peer) = match received {
                    Ok(packet) => packet,
                    // Windows 可能将上一条回包的 ICMP 错误报告到监听套接字。
                    Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused) => continue,
                    Err(error) => return Err(error.into()),
                };
                if len > MAX_UDP || !security.allows(peer, route.listen.port()) {
                    continue;
                }
                let packet = Frame::Datagram(&buffer[..len]).encode();
                if let Some(slot) = peers.get(&peer) {
                    match slot.queue.try_reserve() {
                        Ok(permit) => {
                            permit.send(packet);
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
                let (queue, recv) = mpsc::channel(QUEUE_DEPTH);
                let route = route.clone();
                let identity = identity.clone();
                let listener = listener.clone();
                let endpoint = gateway_endpoint.clone();
                let grant = *grant.borrow();
                let task = tasks.spawn(async move {
                    if let Err(error) = forward(
                        listener,
                        &route,
                        grant,
                        &endpoint,
                        &identity,
                        peer,
                        packet,
                        recv,
                    ).await {
                        tracing::debug!(%peer, %error, "Endpoint UDP 转发失败");
                    }
                    peer
                });
                peers.insert(peer, Peer { task: task.id(), queue });
            }
        }
    }
}

/// 完成网关授权后双向传输数据报，任一方向结束时释放另一方向。
async fn forward(
    listener: Arc<UdpSocket>,
    route: &Route,
    grant: uuid::Uuid,
    gateway_endpoint: &str,
    identity: &watch::Receiver<Arc<ActiveIdentity>>,
    peer: SocketAddr,
    first: Vec<u8>,
    mut queue: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let id = identity.borrow().clone();
    // 每个 UDP 业务会话固定对应一个来源地址。把来源地址带到服务端，
    // 使服务端安全组不会错误地使用 Endpoint 控制连接地址判定。
    let request = Request::VisitManagedSource {
        grant,
        kind: tunnel_protocol::managed_visitors::Kind::Udp,
        peer,
    };
    let socket = timeout(DIAL_TIMEOUT, async {
        let mut socket = wire::connect_visitor(
            gateway_endpoint,
            &route.target_path,
            &id.tls,
            true,
            &request,
        )
        .await?;
        wire::send(&mut socket, &request).await?;
        match wire::receive(&mut socket).await? {
            Response::ReadyDatagrams => Ok::<_, anyhow::Error>(socket),
            Response::Error { message } => bail!("服务端拒绝 Endpoint UDP 入口: {message}"),
            _ => bail!("服务端未确认 Endpoint UDP 会话就绪"),
        }
    })
    .await??;
    let (mut output, mut input) = wire::split(socket);
    wire::write_data(&mut output, first).await?;
    let upload = async {
        while let Some(packet) = queue.recv().await {
            wire::write_data(&mut output, packet).await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let download = async {
        while let Some(raw) = wire::read_data(&mut input).await? {
            let Frame::Datagram(payload) = Frame::decode(&raw)? else {
                bail!("Endpoint UDP 回包不是数据报");
            };
            listener.send_to(payload, peer).await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    timeout(MAX_SESSION_DURATION, async {
        tokio::select! {
            result = upload => result,
            result = download => result,
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("Endpoint UDP 会话达到最大持续时间"))?
}

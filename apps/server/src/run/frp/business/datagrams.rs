//! 复用端口池租约的 UDP 套接字，按 FRP 会话的消息编码转发。

use super::{FrpSession, RateLimit, wrap_work};
use anyhow::Result;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::split,
    net::UdpSocket,
    time::{Instant, sleep, timeout},
};
use tunnel_frp::{
    Error, NewProxy,
    udp::{MAX_DATAGRAM, Packet, PacketCodec, UdpAddress},
};

const MAX_PEERS: usize = 1_024;
const HEADER_BUDGET: usize = 48;
const RESPONSE_MULTIPLIER: usize = 16;
const MAX_CREDIT: usize = 512 * 1024;
const PEER_IDLE: Duration = Duration::from_secs(90);
const WORK_IDLE: Duration = Duration::from_secs(60);
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);

/// 按顺序替换工作连接。一个映射始终只有一个工作连接能收发映射的 UDP 数据报。
pub(in crate::run::frp) async fn serve_udp(
    socket: &UdpSocket,
    session: Arc<FrpSession>,
    proxy: NewProxy,
    rate: Option<RateLimit>,
) -> Result<()> {
    let mut buffer = vec![0; MAX_DATAGRAM + 1];
    loop {
        tokio::select! {
            _ = session.cancellation().cancelled() => return Ok(()),
            result = async {
                let (work, protocol) = session.start_work(&proxy.proxy_name, None, None).await?;
                let work = wrap_work(work, session.token().as_bytes(), &proxy, rate.as_ref())?;
                let codec = PacketCodec::new(protocol, session.udp_binary());
                let (mut from_work, mut to_work) = split(work);
                let peers = Mutex::new(HashMap::new());
                tokio::select! {
                    result = async {
                        loop {
                            let (size, source) = socket.recv_from(&mut buffer).await?;
                            if size > MAX_DATAGRAM {
                                continue;
                            }
                            let remote = UdpAddress::from(source);
                            if !remember(&peers, remote.clone(), source, size) {
                                continue;
                            }
                            let packet = Packet { content: buffer[..size].to_vec(), local: None, remote };
                            match timeout(WRITE_TIMEOUT, codec.write(&mut to_work, &packet)).await? {
                                Ok(()) | Err(Error::FrameTooLarge(_)) => {},
                                Err(error) => return Err(error.into()),
                            }
                        }
                    } => result,
                    result = async {
                        loop {
                            let packet = timeout(WORK_IDLE, codec.read(&mut from_work)).await??;
                            if let Some(packet) = packet
                                && let Some(destination) = destination(&peers, &packet.remote, packet.content.len())
                                && let Err(error) = socket.send_to(&packet.content, destination).await
                            {
                                tracing::debug!(%error, "FRP UDP 回复发送失败");
                            }
                        }
                    } => result,
                }
            } => {
                let result: Result<()> = result;
                if let Err(error) = result {
                    tracing::debug!(%error, proxy = %proxy.proxy_name, "FRP UDP 工作连接结束");
                }
            }
        }
        tokio::select! {
            _ = session.cancellation().cancelled() => return Ok(()),
            _ = sleep(Duration::from_secs(1)) => {},
        }
    }
}

struct Peer {
    socket: SocketAddr,
    last: Instant,
    credit: usize,
}

type Peers = Mutex<HashMap<UdpAddress, Peer>>;

fn remember(peers: &Peers, remote: UdpAddress, socket: SocketAddr, bytes: usize) -> bool {
    let now = Instant::now();
    let mut peers = peers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if peers.len() >= MAX_PEERS && !peers.contains_key(&remote) {
        peers.retain(|_, peer| now.duration_since(peer.last) < PEER_IDLE);
        if peers.len() >= MAX_PEERS {
            return false;
        }
    }
    let peer = peers.entry(remote).or_insert(Peer {
        socket,
        last: now,
        credit: 0,
    });
    if now.duration_since(peer.last) >= PEER_IDLE {
        peer.credit = 0;
    }
    peer.last = now;
    peer.credit = (peer.credit + (bytes + HEADER_BUDGET) * RESPONSE_MULTIPLIER).min(MAX_CREDIT);
    true
}

fn destination(peers: &Peers, address: &UdpAddress, bytes: usize) -> Option<SocketAddr> {
    // 只向近期来访的对端回送，并按请求字节数消耗独立的回复额度。
    let mut peers = peers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let peer = peers
        .get_mut(address)
        .filter(|peer| peer.last.elapsed() < PEER_IDLE)?;
    peer.credit = peer.credit.checked_sub(bytes + HEADER_BUDGET)?;
    Some(peer.socket)
}

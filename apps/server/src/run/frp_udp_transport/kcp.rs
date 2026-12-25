//! 将 FRP KCP 数据报还原为供 TLS 和多路复用使用的字节流。
//!
//! 创建时间：2026-12-11T21:01:00+08:00
//! 版本：0.0.1
//! 作者：xigexb

use super::{
    super::frp_transport::{AcceptedStream, Transport},
    fec::{DATAGRAM_BYTES, Packet},
};
use ::kcp::KCP_OVERHEAD;
use anyhow::{Context, Result};
use std::{collections::HashMap, io::ErrorKind, net::SocketAddr, sync::Arc};
use tokio::{
    io::{DuplexStream, duplex},
    net::UdpSocket,
    sync::{Semaphore, mpsc},
    task::{AbortHandle, JoinSet},
};
use tunnel_gateway::global_security_allows;
use tunnel_session::State;
use tunnel_storage::SecurityProtocol;

/// 监听套接字同时服务的 FRP 对端上限。
const MAX_PEERS: usize = 256;
/// 独立保留原生工作中继的连接预算，兼容接入不会挤占原生名额。
const MAX_NATIVE_PEERS: usize = 1024;
/// 单个对端在分发器与 KCP 之间最多排队的数据报数。
const DATAGRAM_QUEUE: usize = 128;
/// KCP 的数据段命令码。
const PUSH: u8 = 81;
/// KCP 首个数据段序号在段头中的字节范围。
const SEQUENCE_BYTES: std::ops::Range<usize> = 12..16;
/// KCP 的确认、窗口探测及窗口报告命令码。
const CONTROL_COMMANDS: std::ops::RangeInclusive<u8> = 82..=84;
/// 完整接收 UDP 数据报，以便在所有平台上丢弃超长报文。
const UDP_RECEIVE_BYTES: usize = u16::MAX as usize;
/// 双向应用字节流每个方向的容量。
const STREAM_BUFFER_BYTES: usize = 64 * 1024;
mod driver;
use driver::{Mode, drive};

/// 有界队列将原生 KCP 字节流交回网关，使用其真实来源地址执行认证钩子。
pub(in crate::run) type NativeStreams = mpsc::Sender<(DuplexStream, SocketAddr)>;

/// FRP KCP 监听套接字。
pub(in super::super) struct FrpKcpListener {
    socket: UdpSocket,
    native: Option<(NativeStreams, tunnel_transport::RelayTransportTuning)>,
}

/// 一个来源地址当前生效的 KCP 会话。
struct Peer {
    conversation: u32,
    datagrams: mpsc::Sender<Vec<u8>>,
    task: AbortHandle,
}

impl FrpKcpListener {
    /// 绑定指定 UDP 地址，返回 KCP 监听器。
    pub(in super::super) async fn bind(address: SocketAddr) -> Result<Self> {
        let socket = tunnel_transport::bind_kcp_listener_socket(address)
            .await
            .with_context(|| format!("绑定 FRP KCP 入口 {address}"))?;
        tracing::info!(address = %socket.local_addr()?, "FRP KCP 兼容入口已启用");
        Ok(Self {
            socket,
            native: None,
        })
    }

    /// 为原生和 FRP 启用同一接收器，两种编码的命令字节范围不相交。
    pub(in crate::run) fn share(
        &mut self,
        native: NativeStreams,
        tuning: tunnel_transport::RelayTransportTuning,
    ) {
        self.native = Some((native, tuning));
    }

    /// 按来源地址分发数据报。退出时同时取消全部连接任务。
    pub(in super::super) async fn run(
        self,
        state: Arc<State>,
        transport: Transport,
        streams: mpsc::Sender<AcceptedStream>,
    ) -> Result<()> {
        let socket = Arc::new(self.socket);
        let mut packet = vec![0; UDP_RECEIVE_BYTES];
        let mut peers = HashMap::<(SocketAddr, bool), Peer>::new();
        let mut tasks = JoinSet::new();
        let frp_slots = Arc::new(Semaphore::new(MAX_PEERS));
        let native_slots = Arc::new(Semaphore::new(MAX_NATIVE_PEERS));
        loop {
            tokio::select! {
                biased;
                _ = streams.closed() => return Ok(()),
                Some(result) = tasks.join_next_with_id() => match result {
                    Ok((id, peer)) => {
                        if peers.get(&peer).is_some_and(|active| active.task.id() == id) {
                            peers.remove(&peer);
                        }
                    }
                    Err(error) if error.is_cancelled() => {}
                    Err(error) => {
                        peers.retain(|_, active| active.task.id() != error.id());
                        tracing::warn!(%error, "FRP KCP 对端任务异常退出");
                    }
                },
                received = socket.recv_from(&mut packet) => {
                    let (size, peer) = match received {
                        Ok(packet) => packet,
                        Err(error) if matches!(error.kind(), ErrorKind::ConnectionReset | ErrorKind::Interrupted) => continue,
                        Err(error) => return Err(error).context("接收 FRP KCP 数据报"),
                    };
                    let datagram = &packet[..size];
                    let raw = datagram.get(4).is_some_and(|command| (81..=84).contains(command));
                    let mode = if raw {
                        let Some((_, tuning)) = &self.native else { continue };
                        if !(KCP_OVERHEAD..=1400).contains(&size) { continue; }
                        Mode::Native(*tuning)
                    } else {
                        if size > DATAGRAM_BYTES || Packet::parse(datagram).is_none() { continue; }
                        Mode::Frp
                    };
                    let key = (peer, raw);
                    let active = peers.get(&key);
                    if active.is_none()
                        && !global_security_allows(
                            &state,
                            peer.ip(),
                            SecurityProtocol::Udp,
                            socket.local_addr()?.port(),
                        )
                        .await?
                    {
                        tracing::debug!(source = %peer, "全局安全组拒绝 FRP KCP 入口连接");
                        continue;
                    }
                    let previous = active.map(|active| active.conversation);
                    let Some(conv) = opening_conversation(datagram, previous, raw) else {
                        // 拥塞时丢弃当前 UDP 报文，由对端 KCP 恢复，避免阻塞其他对端。
                        if let Some(active) = active && active.datagrams.capacity() != 0 {
                            let _ = active.datagrams.try_send(datagram.to_vec());
                        }
                        continue;
                    };
                    if let Some(old) = peers.remove(&key) {
                        old.task.abort();
                    }
                    // 上限包含已请求取消的任务。满载时由客户端重传首段后重新入队。
                    let slots = if raw { &native_slots } else { &frp_slots };
                    let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                    let mut first = datagram.to_vec();
                    // 原生接入支持客户端委派会话编号，保留 tokio_kcp 的回包语义。
                    let conv = if raw && conv == 0 {
                        let conv = (uuid::Uuid::new_v4().as_u128() as u32).max(1);
                        ::kcp::set_conv(&mut first, conv);
                        conv
                    } else { conv };
                    let native = self.native.as_ref().map(|(sender, _)| sender.clone());
                    let (sender, receiver) = mpsc::channel(DATAGRAM_QUEUE);
                    let socket = socket.clone();
                    let transport = transport.clone();
                    let streams = streams.clone();
                    let task = tasks.spawn(async move {
                        let _permit = permit;
                        if let Err(error) = serve_peer(&socket, peer, mode, conv, first, receiver, transport, streams, native).await {
                            tracing::debug!(%peer, %error, "FRP KCP 对端结束");
                        }
                        key
                    });
                    peers.insert(key, Peer { conversation: conv, datagrams: sender, task });
                },
            }
        }
    }
}

/// 识别合法的新会话。按 kcp-go 的规则，同一地址只能用序号为零的首段接替旧会话。
fn opening_conversation(datagram: &[u8], previous: Option<u32>, raw: bool) -> Option<u32> {
    let payload = if raw {
        datagram
    } else {
        Packet::parse(datagram)?.payload()?
    };
    let conv = ::kcp::get_conv(payload);
    if let Some(previous) = previous
        && (conv == previous || payload[SEQUENCE_BYTES] != [0; 4])
    {
        return None;
    }
    if payload[4] != PUSH || !valid_segments(payload, conv) {
        return None;
    }
    Some(conv)
}

/// 验证每个数据段，保证 KCP 输入使用同一会话且符合 FRP 的字节流模式。
fn valid_segments(mut payload: &[u8], conv: u32) -> bool {
    while let Some(header) = payload.first_chunk::<KCP_OVERHEAD>() {
        let [a, b, c, d] = [header[20], header[21], header[22], header[23]];
        let length = u32::from_le_bytes([a, b, c, d]) as usize;
        let valid_command = match header[4] {
            PUSH => length != 0,
            command if CONTROL_COMMANDS.contains(&command) => length == 0,
            _ => false,
        };
        if !valid_command || header[5] != 0 || ::kcp::get_conv(header) != conv {
            return false;
        }
        let Some(remaining) = payload[KCP_OVERHEAD..].get(length..) else {
            return false;
        };
        payload = remaining;
    }
    payload.is_empty()
}

/// 同时运行 KCP 字节流和 FRP 传输层，直连流交付后继续驱动数据报。
async fn serve_peer(
    socket: &UdpSocket,
    peer: SocketAddr,
    mode: Mode,
    conv: u32,
    first: Vec<u8>,
    receiver: mpsc::Receiver<Vec<u8>>,
    transport: Transport,
    streams: mpsc::Sender<AcceptedStream>,
    native: Option<NativeStreams>,
) -> Result<()> {
    let (app, driver) = duplex(STREAM_BUFFER_BYTES);
    let local = socket.local_addr()?;
    let driving = drive(socket, peer, mode, conv, first, receiver, driver);
    match mode {
        Mode::Frp => {
            tokio::try_join!(
                driving,
                transport.serve_kcp(Box::new(app), peer, local, streams)
            )?;
        }
        Mode::Native(_) => {
            native
                .context("原生 KCP 接收队列未就绪")?
                .try_send((app, peer))
                .map_err(|_| anyhow::anyhow!("原生 KCP 接收队列已满或关闭"))?;
            driving.await?;
        }
    }
    Ok(())
}

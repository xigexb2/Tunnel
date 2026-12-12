//! 将 FRP KCP 数据报还原为供 TLS 和多路复用使用的字节流。
//!
//! 创建时间：2026-12-11T21:01:00+08:00
//! 版本：0.0.1
//! 作者：xigexb

use super::{
    super::frp_transport::{AcceptedStream, Transport},
    fec::{DATAGRAM_BYTES, Fec, KCP_PACKET_BYTES, PARITY_SHARDS, Packet},
};
use ::kcp::{KCP_OVERHEAD, Kcp};
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashMap,
    io::{self, ErrorKind, Write},
    net::SocketAddr,
    sync::{Arc, mpsc as sync_mpsc},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    net::UdpSocket,
    sync::mpsc,
    task::{AbortHandle, JoinSet},
    time::{MissedTickBehavior, interval},
};

/// FRP v0.72.0 配置的 KCP 发送窗口。
const SEND_WINDOW: u16 = 1024;
/// 接收窗口约束单个慢读连接积压的 KCP 数据段。
const RECEIVE_WINDOW: u16 = 256;
/// 本地已接收但尚未确认的应用数据段上限。
const SEND_QUEUE: usize = 256;
/// 监听套接字同时服务的 FRP 对端上限。
const MAX_PEERS: usize = 256;
/// 单个对端在分发器与 KCP 之间最多排队的数据报数。
const DATAGRAM_QUEUE: usize = 128;
/// KCP 的数据段命令码。
const PUSH: u8 = 81;
/// KCP 首个数据段序号在段头中的字节范围。
const SEQUENCE_BYTES: std::ops::Range<usize> = 12..16;
/// KCP 的确认、窗口探测及窗口报告命令码。
const CONTROL_COMMANDS: std::ops::RangeInclusive<u8> = 82..=84;
/// 每次 KCP 刷新前可累计的输入数据报数，防止确认队列无限增长。
const ACK_BATCH: usize = 32;
/// 一次刷新可输出应用发送队列、原始和恢复报文的确认及窗口探测。
const OUTPUT_QUEUE: usize = SEND_QUEUE + ACK_BATCH * (1 + PARITY_SHARDS) + 2;
/// 完整接收 UDP 数据报，以便在所有平台上丢弃超长报文。
const UDP_RECEIVE_BYTES: usize = u16::MAX as usize;
/// 双向应用字节流每个方向的容量。
const STREAM_BUFFER_BYTES: usize = 64 * 1024;
/// FRP 的 KCP 刷新间隔，毫秒。
const TICK_MILLIS: u64 = 20;
/// 应用读到 EOF 后仍可重传未确认的输出。
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// KCP 没有关闭帧，因此空闲对端必须定期回收。
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// FRP KCP 监听套接字。
pub(in super::super) struct FrpKcpListener(UdpSocket);

/// 一个来源地址当前生效的 KCP 会话。
struct Peer {
    conversation: u32,
    datagrams: mpsc::Sender<Vec<u8>>,
    task: AbortHandle,
}

impl FrpKcpListener {
    /// 绑定指定 UDP 地址，返回 KCP 监听器。
    pub(in super::super) async fn bind(address: SocketAddr) -> Result<Self> {
        let socket = UdpSocket::bind(address)
            .await
            .with_context(|| format!("绑定 FRP KCP 入口 {address}"))?;
        tracing::info!(address = %socket.local_addr()?, "FRP KCP 兼容入口已启用");
        Ok(Self(socket))
    }

    /// 按来源地址分发数据报。退出时同时取消全部连接任务。
    pub(in super::super) async fn run(
        self,
        transport: Transport,
        streams: mpsc::Sender<AcceptedStream>,
    ) -> Result<()> {
        let socket = Arc::new(self.0);
        let mut packet = vec![0; UDP_RECEIVE_BYTES];
        let mut peers = HashMap::<SocketAddr, Peer>::new();
        let mut tasks = JoinSet::new();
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
                    if size > DATAGRAM_BYTES {
                        continue;
                    }
                    let active = peers.get(&peer);
                    let previous = active.map(|active| active.conversation);
                    let Some(conv) = opening_conversation(datagram, previous) else {
                        // 拥塞时丢弃当前 UDP 报文，由对端 KCP 恢复，避免阻塞其他对端。
                        if let Some(active) = active && active.datagrams.capacity() != 0 {
                            let _ = active.datagrams.try_send(datagram.to_vec());
                        }
                        continue;
                    };
                    if let Some(old) = peers.remove(&peer) {
                        old.task.abort();
                    }
                    // 上限包含已请求取消的任务。满载时由客户端重传首段后重新入队。
                    if tasks.len() >= MAX_PEERS {
                        continue;
                    }
                    let first = datagram.to_vec();
                    let (sender, receiver) = mpsc::channel(DATAGRAM_QUEUE);
                    let socket = socket.clone();
                    let transport = transport.clone();
                    let streams = streams.clone();
                    let task = tasks.spawn(async move {
                        if let Err(error) = serve_peer(&socket, peer, conv, first, receiver, transport, streams).await {
                            tracing::debug!(%peer, %error, "FRP KCP 对端结束");
                        }
                        peer
                    });
                    peers.insert(peer, Peer { conversation: conv, datagrams: sender, task });
                },
            }
        }
    }
}

/// 识别合法的新会话。按 kcp-go 的规则，同一地址只能用序号为零的首段接替旧会话。
fn opening_conversation(datagram: &[u8], previous: Option<u32>) -> Option<u32> {
    let payload = Packet::parse(datagram)?.payload()?;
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

/// 将 KCP 的同步输出收集到本次刷新对应的有界队列。
struct DatagramOutput(sync_mpsc::SyncSender<Vec<u8>>);

impl Write for DatagramOutput {
    /// 将完整 KCP 数据报送入当前任务的输出队列。
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.try_send(buf.to_vec()).map_err(io::Error::other)?;
        Ok(buf.len())
    }

    /// 输出随外层异步循环刷新。
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// 同时运行 KCP 字节流和 FRP 传输层，直连流交付后继续驱动数据报。
async fn serve_peer(
    socket: &UdpSocket,
    peer: SocketAddr,
    conv: u32,
    first: Vec<u8>,
    receiver: mpsc::Receiver<Vec<u8>>,
    transport: Transport,
    streams: mpsc::Sender<AcceptedStream>,
) -> Result<()> {
    let (app, driver) = duplex(STREAM_BUFFER_BYTES);
    let local = socket.local_addr()?;
    tokio::try_join!(
        drive(socket, peer, conv, first, receiver, driver),
        transport.serve_kcp(Box::new(app), peer, local, streams),
    )?;
    Ok(())
}

/// 处理单个对端的收发、重传、应用反压与连接回收。
async fn drive(
    socket: &UdpSocket,
    peer: SocketAddr,
    conv: u32,
    first: Vec<u8>,
    mut receiver: mpsc::Receiver<Vec<u8>>,
    stream: DuplexStream,
) -> Result<()> {
    let (send, outgoing) = sync_mpsc::sync_channel(OUTPUT_QUEUE);
    let mut kcp = Kcp::new_stream(conv, DatagramOutput(send));
    kcp.set_mtu(KCP_PACKET_BYTES)?;
    kcp.set_wndsize(SEND_WINDOW, RECEIVE_WINDOW);
    kcp.set_nodelay(true, TICK_MILLIS as i32, 2, true);
    let mut fec = Fec::new()?;
    let (mut read, mut write) = tokio::io::split(stream);
    let mut receive_buffer = [0; KCP_PACKET_BYTES];
    let mut pending = 0..0;
    let mut send_buffer = [0; KCP_PACKET_BYTES - KCP_OVERHEAD];
    let start = Instant::now();
    let mut activity = start;
    let mut drain = None;
    let mut batch = 0;
    let mut clock = interval(Duration::from_millis(TICK_MILLIS));
    clock.set_missed_tick_behavior(MissedTickBehavior::Skip);
    kcp.update(0)?;
    input(&mut fec, &mut kcp, &first)?;

    loop {
        if pending.is_empty() && kcp.peeksize().is_ok() {
            pending = 0..kcp.recv(&mut receive_buffer)?;
        }
        tokio::select! {
            _ = clock.tick() => {
                let now = Instant::now();
                if let Some(deadline) = drain
                    && (kcp.wait_snd() == 0 || now >= deadline)
                {
                    return Ok(());
                }
                ensure!(now.duration_since(activity) < IDLE_TIMEOUT, "FRP KCP 对端空闲超时");
                kcp.update(now.duration_since(start).as_millis() as u32)?;
                ensure!(!kcp.is_dead_link(), "FRP KCP 对端未确认重传数据");
                batch = 0;
            }
            datagram = receiver.recv() => {
                let Some(datagram) = datagram else { return Ok(()) };
                if input(&mut fec, &mut kcp, &datagram)? {
                    activity = Instant::now();
                }
                batch += 1;
                if batch >= ACK_BATCH {
                    kcp.flush_ack()?;
                    batch = 0;
                }
            }
            sent = write.write(&receive_buffer[pending.clone()]), if !pending.is_empty() => {
                match sent {
                    Ok(0) => return Ok(()),
                    Ok(sent) => pending.start += sent,
                    Err(error) if error.kind() == ErrorKind::BrokenPipe => return Ok(()),
                    Err(error) => return Err(error).context("交付 FRP KCP 字节流"),
                }
            }
            received = read.read(&mut send_buffer), if drain.is_none() && kcp.wait_snd() < SEND_QUEUE => {
                let size = received.context("读取 FRP KCP 字节流")?;
                if size == 0 {
                    drain = Some(Instant::now() + DRAIN_TIMEOUT);
                } else {
                    kcp.send(&send_buffer[..size])?;
                }
            }
        }
        while let Ok(segment) = outgoing.try_recv() {
            fec.encode(&segment, |datagram| {
                // UDP 发送队列满时依赖 KCP 重传，连接任务可继续接收确认。
                let _ = socket.try_send_to(datagram, peer);
            })?;
        }
    }
}

/// 向 KCP 交付原始及恢复的数据段。只有有效数据分片刷新空闲时间。
fn input(fec: &mut Fec, kcp: &mut Kcp<DatagramOutput>, datagram: &[u8]) -> Result<bool> {
    let Some(packet) = Packet::parse(datagram) else {
        return Ok(false);
    };
    let conversation = kcp.conv();
    let mut activity = false;
    if let Some(payload) = packet.payload() {
        if !valid_segments(payload, conversation) {
            return Ok(false);
        }
        kcp.input(payload)?;
        activity = true;
    }
    fec.recover(packet, |payload| {
        if valid_segments(payload, conversation) {
            // 这里已检查完整数据段格式，恢复失败仍由 KCP 重传补齐。
            activity |= kcp.input(payload).is_ok();
        }
    });
    Ok(activity)
}

//! 驱动原生裸 KCP 与 FRP FEC 封装的可靠字节流。
//!
//! author: xigexb
//! data: 2026-12-12T13:38:23+08:00
//! since: 0.0.2

use super::{
    super::fec::{Fec, KCP_PACKET_BYTES, PARITY_SHARDS, Packet},
    valid_segments,
};
use ::kcp::{KCP_OVERHEAD, Kcp};
use anyhow::{Context, Result, ensure};
use std::{
    io::{self, ErrorKind, Write},
    net::SocketAddr,
    sync::mpsc as sync_mpsc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::UdpSocket,
    sync::mpsc,
    time::{MissedTickBehavior, interval},
};
use tunnel_transport::RelayTransportTuning;

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Frp,
    Native(RelayTransportTuning),
}
/// FRP v0.72.0 配置的 KCP 发送窗口。
const SEND_WINDOW: u16 = 1024;
/// 接收窗口约束单个慢读连接积压的 KCP 数据段。
const RECEIVE_WINDOW: u16 = 256;
/// 本地已接收但尚未确认的应用数据段上限。
const SEND_QUEUE: usize = 256;
/// 每次 KCP 刷新前可累计的输入数据报数，防止确认队列无限增长。
const ACK_BATCH: usize = 32;
/// 一次刷新可输出应用发送队列、原始和恢复报文的确认及窗口探测。
const OUTPUT_QUEUE: usize = SEND_QUEUE + ACK_BATCH * (1 + PARITY_SHARDS) + 2;
/// FRP 的 KCP 刷新间隔，毫秒。
const TICK_MILLIS: u64 = 20;
/// 应用读到 EOF 后仍可重传未确认的输出。
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// KCP 没有关闭帧，因此空闲对端必须定期回收。
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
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

/// 处理单个对端的收发、重传、应用反压与连接回收。
pub(super) async fn drive(
    socket: &UdpSocket,
    peer: SocketAddr,
    mode: Mode,
    conv: u32,
    first: Vec<u8>,
    mut receiver: mpsc::Receiver<Vec<u8>>,
    stream: DuplexStream,
) -> Result<()> {
    let (send, outgoing) = sync_mpsc::sync_channel(OUTPUT_QUEUE);
    let mut kcp = Kcp::new_stream(conv, DatagramOutput(send));
    let (mtu, tick, idle, mut fec) = match mode {
        Mode::Frp => {
            kcp.set_wndsize(SEND_WINDOW, RECEIVE_WINDOW);
            kcp.set_nodelay(true, TICK_MILLIS as i32, 2, true);
            (
                KCP_PACKET_BYTES,
                TICK_MILLIS,
                IDLE_TIMEOUT,
                Some(Fec::new()?),
            )
        }
        Mode::Native(tuning) => {
            kcp.set_wndsize(128, 256);
            kcp.set_nodelay(true, 10, 2, false);
            (
                usize::from(tuning.kcp_mtu),
                10,
                Duration::from_secs(tuning.kcp_idle_timeout_secs.into()),
                None,
            )
        }
    };
    kcp.set_mtu(mtu)?;
    let (mut read, mut write) = tokio::io::split(stream);
    let mut receive_buffer = [0; 1400];
    let mut pending = 0..0;
    let mut send_buffer = vec![0; mtu - KCP_OVERHEAD];
    let start = Instant::now();
    let mut activity = start;
    let mut drain = None;
    let mut batch = 0;
    let mut clock = interval(Duration::from_millis(tick));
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
                ensure!(now.duration_since(activity) < idle, "KCP 对端空闲超时");
                kcp.update(now.duration_since(start).as_millis() as u32)?;
                ensure!(!kcp.is_dead_link(), "KCP 对端未确认重传数据");
                batch = 0;
            }
            datagram = receiver.recv() => {
                let Some(datagram) = datagram else { return Ok(()) };
                if input(&mut fec, &mut kcp, &datagram)? {
                    activity = Instant::now();
                }
                batch += 1;
                if fec.is_none() || batch >= ACK_BATCH {
                    kcp.flush_ack()?;
                    batch = 0;
                }
            }
            sent = write.write(&receive_buffer[pending.clone()]), if !pending.is_empty() => {
                match sent {
                    Ok(0) => return Ok(()),
                    Ok(sent) => pending.start += sent,
                    Err(error) if error.kind() == ErrorKind::BrokenPipe => return Ok(()),
                    Err(error) => return Err(error).context("交付 KCP 字节流"),
                }
            }
            received = read.read(&mut send_buffer), if drain.is_none() && kcp.wait_snd() < SEND_QUEUE => {
                let size = received.context("读取 KCP 字节流")?;
                if size == 0 {
                    drain = Some(Instant::now() + DRAIN_TIMEOUT);
                } else {
                    kcp.send(&send_buffer[..size])?;
                    if fec.is_none() { kcp.flush()?; }
                }
            }
        }
        while let Ok(segment) = outgoing.try_recv() {
            // UDP 发送队列满时依赖 KCP 重传，连接任务可继续接收确认。
            if let Some(fec) = &mut fec {
                fec.encode(&segment, |datagram| {
                    let _ = socket.try_send_to(datagram, peer);
                })?;
            } else {
                let _ = socket.try_send_to(&segment, peer);
            }
        }
    }
}

/// 向 KCP 交付原始及恢复的数据段。只有有效数据分片刷新空闲时间。
fn input(fec: &mut Option<Fec>, kcp: &mut Kcp<DatagramOutput>, datagram: &[u8]) -> Result<bool> {
    let Some(fec) = fec else {
        if !valid_segments(datagram, kcp.conv()) {
            return Ok(false);
        }
        kcp.input(datagram)?;
        return Ok(true);
    };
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

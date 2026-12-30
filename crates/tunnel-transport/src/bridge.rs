//! 将本地 TCP 字节流与隧道 TCP 数据帧及半关闭帧双向桥接。

use crate::{Socket, bandwidth, read_data, split, write_data};
use anyhow::{Context, Result, anyhow, bail};
use futures_util::SinkExt;
use std::{future::Future, io, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::Notify,
    time::timeout,
};
use tunnel_protocol::{IO_TIMEOUT_SECS, frame::Frame};

const CLOSE_SIGNAL_TIMEOUT: Duration = Duration::from_millis(250);

/// TCP 半关闭由专用帧表示，两个方向独立转发。
pub async fn tcp_bridge(socket: Socket, tcp: TcpStream) -> Result<()> {
    tcp_bridge_metered(socket, tcp, |_| {}, |_| {}).await
}

/// 只统计已经成功交给另一侧的字节，不含隧道帧头。
pub async fn tcp_bridge_metered(
    socket: Socket,
    tcp: TcpStream,
    uploaded: impl Fn(usize) + Send + Sync,
    downloaded: impl Fn(usize) + Send + Sync,
) -> Result<()> {
    let (rd, wr) = tcp.into_split();
    stream_bridge_metered(socket, rd, wr, uploaded, downloaded).await
}

/// 将流的读写两侧映射为 TCP 数据帧和半关闭帧
pub async fn stream_bridge_metered(
    socket: Socket,
    rd: impl AsyncRead + Unpin + Send,
    wr: impl AsyncWrite + Unpin + Send,
    uploaded: impl Fn(usize) + Send + Sync,
    downloaded: impl Fn(usize) + Send + Sync,
) -> Result<()> {
    stream_bridge(
        socket,
        rd,
        wr,
        uploaded,
        downloaded,
        None,
        (|_, _| std::future::ready(Ok(())), std::future::pending()),
    )
    .await
}

/// 桥接通用双向流，同时落实当前连接的双向限速
pub async fn stream_bridge_limited(
    socket: Socket,
    rd: impl AsyncRead + Unpin + Send,
    wr: impl AsyncWrite + Unpin + Send,
    bandwidth: bandwidth::ConnectionBandwidth<'_>,
    uploaded: impl Fn(usize) + Send + Sync,
    downloaded: impl Fn(usize) + Send + Sync,
    stop: impl Future<Output = bool> + Send,
) -> Result<()> {
    stream_bridge(
        socket,
        rd,
        wr,
        uploaded,
        downloaded,
        Some(bandwidth),
        (|_, _| std::future::ready(Ok(())), stop),
    )
    .await
}

/// 原生 TCP 桥接同时应用映射总限速和逐连接限速
pub async fn tcp_bridge_limited<F>(
    socket: Socket,
    tcp: &mut TcpStream,
    prefix: Vec<u8>,
    bandwidth: bandwidth::ConnectionBandwidth<'_>,
    uploaded: impl Fn(usize) + Send + Sync,
    downloaded: impl Fn(usize) + Send + Sync,
    before_write: impl Fn(usize, bool) -> F + Send + Sync,
) -> Result<()>
where
    F: Future<Output = Result<()>> + Send,
{
    let (rd, wr) = tcp.split();
    // 预读内容和后续字节共用限速、配额、计量与半关闭处理。
    let rd = io::Cursor::new(prefix).chain(rd);
    stream_bridge(
        socket,
        rd,
        wr,
        uploaded,
        downloaded,
        Some(bandwidth),
        (before_write, std::future::pending()),
    )
    .await
}

/// 网关主动撤销连接时立即释放套接字，避免残留业务流占用已释放的端口。
pub fn reset_tcp_on_drop(tcp: &TcpStream) -> std::io::Result<()> {
    socket2::SockRef::from(tcp).set_linger(Some(std::time::Duration::ZERO))
}

async fn stream_bridge<F>(
    socket: Socket,
    mut rd: impl AsyncRead + Unpin + Send,
    mut wr: impl AsyncWrite + Unpin + Send,
    uploaded: impl Fn(usize) + Send + Sync,
    downloaded: impl Fn(usize) + Send + Sync,
    bandwidth: Option<bandwidth::ConnectionBandwidth<'_>>,
    (before_write, stop): (
        impl Fn(usize, bool) -> F + Send + Sync,
        impl Future<Output = bool> + Send,
    ),
) -> Result<()>
where
    F: Future<Output = Result<()>> + Send,
{
    let half_close_idle = socket.half_close_idle;
    let download_activity = Notify::new();
    let (mut out, mut input) = split(socket);
    let (mut ingress, mut egress) = match bandwidth {
        Some(bandwidth) => (Some(bandwidth.ingress), Some(bandwidth.egress)),
        None => (None, None),
    };
    let forwarding = async {
        let upload = async {
            let mut buffer = [0; tunnel_protocol::frame::MAX_TCP];
            loop {
                let len = rd.read(&mut buffer).await.context("读取本地 TCP")?;
                let frame = if len == 0 {
                    Frame::HalfClose
                } else {
                    if let Some(ingress) = &mut ingress {
                        ingress.acquire(len as u64).await?;
                    }
                    before_write(len, true).await?;
                    Frame::Tcp(&buffer[..len])
                };
                write_data(&mut out, frame.encode()).await?;
                if len == 0 {
                    return Ok::<_, anyhow::Error>(());
                }
                uploaded(len);
            }
        };
        let download = async {
            loop {
                let bytes = read_data(&mut input).await?.ok_or_else(|| {
                    anyhow!(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "未收到半关闭帧"
                    ))
                })?;
                match Frame::decode(&bytes)? {
                    Frame::Tcp(bytes) => {
                        if let Some(egress) = &mut egress {
                            egress.acquire(bytes.len() as u64).await?;
                        }
                        before_write(bytes.len(), false).await?;
                        timeout(Duration::from_secs(IO_TIMEOUT_SECS), wr.write_all(bytes))
                            .await?
                            .context("写入本地 TCP")?;
                        if half_close_idle.is_some() && !bytes.is_empty() {
                            download_activity.notify_one();
                        }
                        downloaded(bytes.len());
                    }
                    Frame::HalfClose => {
                        wr.shutdown().await.context("关闭本地 TCP 写侧")?;
                        return Ok::<_, anyhow::Error>(());
                    }
                    Frame::Datagram(_) => bail!("TCP 连接不能接收 UDP 帧"),
                }
            }
        };
        let Some(idle) = half_close_idle else {
            tokio::try_join!(upload, download)?;
            return Ok(());
        };
        tokio::pin!(upload, download);
        tokio::select! {
            result = &mut download => {
                result?;
                upload.await
            }
            result = &mut upload => {
                result?;
                // KCP 拨号端可能收不到对端退出信号。本地读到 EOF 后，仍继续转发下行数据。
                let drain = async {
                    while timeout(idle, download_activity.notified()).await.is_ok() {}
                };
                tokio::select! {
                    biased;
                    result = &mut download => result,
                    _ = drain => bail!("TCP 半关闭后等待下行数据空闲超时"),
                }
            }
        }
    };
    let notify_peer = tokio::select! {
        biased;
        notify_peer = stop => notify_peer,
        result = forwarding => return result,
    };
    if notify_peer {
        // 工作转发已取消，KCP 通过既有承载关闭帧通知对端释放本地目标。
        timeout(CLOSE_SIGNAL_TIMEOUT, out.close()).await??;
    }
    Ok(())
}

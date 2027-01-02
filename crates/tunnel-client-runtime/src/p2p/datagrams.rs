//! 将签名租约下的单条 QUIC 双向流与独立 UDP 目标套接字互转，保留数据报边界。
//!
//! 创建时间：2027-01-03T00:14:25+08:00
//! 版本：0.0.10
//! 作者：xigexb

use anyhow::{Context, Result};
use std::{
    io,
    net::SocketAddr,
    ops::Range,
    pin::Pin,
    task::{Context as PollContext, Poll, Waker, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UdpSocket,
};
use tunnel_protocol::frame::MAX_UDP;

/// 长度头使用网络字节序，数值仅包含 UDP 负载长度。
const HEADER: usize = size_of::<u16>();

/// 每个方向最多保留一个数据报。租约撤销或任务取消时直接释放套接字及未完成帧。
pub(super) struct Stream {
    socket: UdpSocket,
    reply: Vec<u8>,
    pending: Range<usize>,
    request: Vec<u8>,
    reader: Option<Waker>,
    closed: bool,
}

impl Stream {
    /// 在回复就绪前绑定并连接目标，内核只交付来自该目标的响应。
    pub(super) async fn connect(target: SocketAddr) -> Result<Self> {
        let bind = if target.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind)
            .await
            .context("绑定 UDP 直连套接字失败")?;
        socket
            .connect(target)
            .await
            .context("连接 UDP 直连目标失败")?;
        Ok(Self {
            socket,
            // 先容纳完整数据报，再判定协议长度，避免系统截断后转发残包。
            reply: vec![0; HEADER + usize::from(u16::MAX)],
            pending: 0..0,
            request: Vec::new(),
            reader: None,
            closed: false,
        })
    }
}

impl AsyncRead for Stream {
    /// 从目标收包并生成长度帧，空数据报产生两个零字节，只有关闭后才返回 EOF。
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.pending.is_empty() {
            if this.closed {
                return Poll::Ready(Ok(()));
            }
            let mut packet = ReadBuf::new(&mut this.reply[HEADER..]);
            match this.socket.poll_recv(cx, &mut packet) {
                Poll::Pending => {
                    this.reader = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Poll::Ready(result) => result?,
            }
            this.reader = None;
            let length = packet.filled().len();
            if length > MAX_UDP {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "UDP 直连响应超长",
                )));
            }
            this.reply[..HEADER].copy_from_slice(&(length as u16).to_be_bytes());
            this.pending = 0..HEADER + length;
        }
        let count = output.remaining().min(this.pending.len());
        let start = this.pending.start;
        output.put_slice(&this.reply[start..start + count]);
        this.pending.start += count;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    /// 每次最多消耗一帧。末段写入必须等到目标套接字接受整包，避免重试时重复投递。
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let frame = &mut this.request;
        let prior = frame.len();
        let header = bytes.len().min(HEADER.saturating_sub(prior));
        frame.extend_from_slice(&bytes[..header]);
        if frame.len() < HEADER {
            return Poll::Ready(Ok(header));
        }
        let length = usize::from(u16::from_be_bytes([frame[0], frame[1]]));
        if length > MAX_UDP {
            frame.truncate(prior);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UDP 直连请求超长",
            )));
        }
        let total = HEADER + length;
        let count = bytes.len().min(total - prior);
        frame.extend_from_slice(&bytes[header..count]);
        if frame.len() < total {
            return Poll::Ready(Ok(count));
        }
        let sent = this.socket.poll_send(cx, &frame[HEADER..]);
        // Pending 和错误都没有消费本次输入，必须恢复之前已确认的半帧。
        frame.truncate(prior);
        if ready!(sent)? != length {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "UDP 直连发送不完整",
            )));
        }
        frame.clear();
        Poll::Ready(Ok(count))
    }

    /// 完整帧在写入时已提交，尚未集齐的帧不能提前投递。
    fn poll_flush(self: Pin<&mut Self>, _: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// 访问端结束会话时唤醒挂起的目标读取，拒绝把半帧当作正常结束。
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        self.closed = true;
        if let Some(reader) = self.reader.take() {
            reader.wake();
        }
        if !self.request.is_empty() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "UDP 直连请求被截断",
            )));
        }
        Poll::Ready(Ok(()))
    }
}

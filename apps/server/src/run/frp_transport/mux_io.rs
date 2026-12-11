//! 在 yamux 承载读空闲时终止连接，回收关联的 FRP 子流
//!
//! 创建时间：2026-12-11T21:10:00+08:00
//! 版本：0.0.1
//! 作者：xigexb

use super::{Io, MUX_KEEPALIVE_INTERVAL};
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep, sleep},
};

/// 探活发送后等待对端数据的最长时间
const KEEPALIVE_GRACE: Duration = Duration::from_secs(10);

/// 单次探活间隔与应答时间合计的读取空闲期限
const READ_IDLE_TIMEOUT: Duration = MUX_KEEPALIVE_INTERVAL.saturating_add(KEEPALIVE_GRACE);

/// 持有原始字节流，在连续读空闲时使 yamux 驱动退出
pub(super) struct MuxIo {
    io: Box<dyn Io>,
    idle: Pin<Box<Sleep>>,
}

impl MuxIo {
    /// 创建监测器，从构造时开始监测进展
    pub(super) fn new(io: Box<dyn Io>) -> Self {
        Self {
            io,
            idle: Box::pin(sleep(READ_IDLE_TIMEOUT)),
        }
    }
}

impl AsyncRead for MuxIo {
    /// 转发读取并在收到数据时延后空闲期限
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.io).poll_read(cx, buf) {
            Poll::Ready(result) => {
                if buf.filled().len() > before {
                    self.idle.as_mut().reset(Instant::now() + READ_IDLE_TIMEOUT);
                }
                Poll::Ready(result)
            }
            // yamux 的 RTT 探测没有应答超时，持续无入站数据时由承载释放连接
            Poll::Pending if self.idle.as_mut().poll(cx).is_ready() => Poll::Ready(Err(
                io::Error::new(io::ErrorKind::TimedOut, "FRP yamux 承载读取空闲超时"),
            )),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for MuxIo {
    /// 将写入交给原始字节流
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, bytes)
    }

    /// 刷新原始字节流
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    /// 关闭原始字节流的写侧
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

//! 在复用工作流边界统计实际读写，不计底层连接的保活流量。
//!
//! 创建时间：2026-12-30T12:51:00+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::Lease;
use crate::Io;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

struct Tracked<T> {
    stream: T,
    lease: Lease,
}

impl Lease {
    /// 同一数据流始终绑定到原有连接，流结束或任务取消时自动释放租约。
    pub(in crate::relay_transport) fn track<T: Io>(self, stream: T) -> impl Io {
        Tracked {
            stream,
            lease: self,
        }
    }
}

impl<T: Io> AsyncRead for Tracked<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buffer);
        if let Poll::Ready(Ok(())) = result {
            self.lease.read(buffer.filled().len() - before);
        }
        result
    }
}

impl<T: Io> AsyncWrite for Tracked<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, data);
        self.lease.write(&result);
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

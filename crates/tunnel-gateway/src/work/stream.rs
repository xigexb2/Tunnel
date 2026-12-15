//! 将各中继协议的并发名额绑定至工作流生命周期

use std::{
    io,
    pin::Pin,
    task::{Context as PollContext, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, watch},
};

/// 将并发名额随流移交给访问侧，转发结束或任务取消时释放。
pub(crate) struct RelayStream<S> {
    stream: S,
    _permit: OwnedSemaphorePermit,
    _carrier: Option<watch::Receiver<()>>,
}

impl<S> RelayStream<S> {
    pub(crate) fn new(stream: S, permit: OwnedSemaphorePermit) -> Self {
        Self {
            stream,
            _permit: permit,
            _carrier: None,
        }
    }

    /// 复用承载等待最后一条工作流实际释放，覆盖绑定完成后的整个转发阶段。
    pub(crate) fn with_carrier(mut self, carrier: watch::Receiver<()>) -> Self {
        self._carrier = Some(carrier);
        self
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RelayStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RelayStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

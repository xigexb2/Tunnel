//! 组合 QUIC 双向流的发送与接收方向。

use quinn::{Endpoint, RecvStream, SendStream};
use std::{
    io,
    pin::Pin,
    task::{Context as PollContext, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct QuicStream {
    send: SendStream,
    recv: RecvStream,
    _endpoint: Option<Endpoint>,
}

impl QuicStream {
    pub fn new(send: SendStream, recv: RecvStream) -> Self {
        Self {
            send,
            recv,
            _endpoint: None,
        }
    }

    /// 独立 QUIC 客户端的端点随业务流释放。
    pub(crate) fn with_endpoint(mut self, endpoint: Endpoint) -> Self {
        self._endpoint = Some(endpoint);
        self
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buffer)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

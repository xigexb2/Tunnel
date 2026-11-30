//! 将完整的 WebSocket 二进制消息顺序交给内层 TLS

use super::Io;
use futures_util::{Sink, Stream};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Bytes, Error, Message},
};

const WRITE_CHUNK: usize = 16 * 1024;

pub struct WsByteStream {
    inner: WebSocketStream<Box<dyn Io>>,
    buffered: Bytes,
    reply_pending: bool,
}

impl WsByteStream {
    pub fn new(inner: WebSocketStream<Box<dyn Io>>) -> Self {
        Self {
            inner,
            buffered: Bytes::new(),
            reply_pending: false,
        }
    }
}

impl AsyncRead for WsByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.reply_pending {
            ready!(Pin::new(&mut self.inner).poll_flush(cx)).map_err(io_error)?;
            self.reply_pending = false;
        }
        if self.buffered.is_empty() {
            match ready!(Pin::new(&mut self.inner).poll_next(cx)) {
                Some(Ok(Message::Binary(bytes))) => self.buffered = bytes,
                None | Some(Ok(Message::Close(_))) => return Poll::Ready(Ok(())),
                Some(Ok(Message::Ping(_))) => self.reply_pending = true,
                Some(Ok(Message::Pong(_))) => {}
                Some(Ok(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "内层 TLS 只接受 WebSocket 二进制数据",
                    )));
                }
                Some(Err(error)) => return Poll::Ready(Err(io_error(error))),
            }
            if self.buffered.is_empty() {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
        let length = buffer.remaining().min(self.buffered.len());
        buffer.put_slice(&self.buffered.split_to(length));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for WsByteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut stream = Pin::new(&mut self.inner);
        ready!(stream.as_mut().poll_ready(cx)).map_err(io_error)?;
        let length = buffer.len().min(WRITE_CHUNK);
        stream
            .start_send(Message::Binary(Bytes::copy_from_slice(&buffer[..length])))
            .map_err(io_error)?;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx).map_err(io_error)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx).map_err(io_error)
    }
}

fn io_error(error: Error) -> io::Error {
    match error {
        Error::Io(error) => error,
        error => io::Error::other(error),
    }
}

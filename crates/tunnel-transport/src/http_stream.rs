//! HTTP/2 双流在同一个双向 TLS 连接中传送有界的原生帧

use h2::{RecvStream, SendStream};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::oneshot,
};
use tokio_tungstenite::tungstenite::Bytes;

mod client;
mod http1;
pub use client::connect;
pub use http1::{H1_ALPN, H1_OUTER_UPGRADE, H1_UPGRADE, connect as connect_h1};

pub const ALPN: &[u8] = b"h2";
pub const SESSION_HEADER: &str = "x-xigexb-http-session";
pub const KIND_HEADER: &str = "x-xigexb-http-kind";
pub const SESSION_SUFFIX: &str = "/sessions";
pub const STREAM_WINDOW: u32 = 65_535;
pub const HEADER_BYTES: u32 = 8 * 1024;
pub const SEND_BYTES: usize = 32 * 1024;

/// 在 HTTP 流控许可内读写，一个方向至多持有一个待消费的 DATA 块
pub struct HttpStream {
    inbound: RecvStream,
    outbound: SendStream<Bytes>,
    received: Bytes,
    sent_eof: bool,
    // 最后释放通知发送端，确保驱动先观察到业务流句柄已释放。
    driver_lifetime: Option<oneshot::Sender<()>>,
}

impl HttpStream {
    pub fn new(inbound: RecvStream, outbound: SendStream<Bytes>) -> Self {
        Self {
            inbound,
            outbound,
            received: Bytes::new(),
            sent_eof: false,
            driver_lifetime: None,
        }
    }
}

impl Drop for HttpStream {
    fn drop(&mut self) {
        if !self.sent_eof {
            // HTTP/2 在流句柄最后一次释放前排队结束标志，避免取消已排队的业务尾帧
            let _ = self.outbound.send_data(Bytes::new(), true);
        }
    }
}

impl AsyncRead for HttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        for _ in 0..16 {
            if !self.received.is_empty() {
                let len = buf.remaining().min(self.received.len());
                buf.put_slice(&self.received.split_to(len));
                self.inbound
                    .flow_control()
                    .release_capacity(len)
                    .map_err(io::Error::other)?;
                return Poll::Ready(Ok(()));
            }
            match ready!(self.inbound.poll_data(cx)) {
                Some(Ok(data)) => self.received = data,
                Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
                None => return Poll::Ready(Ok(())),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl AsyncWrite for HttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.sent_eof {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP 双流发送侧已关闭",
            )));
        }
        let requested = data.len().min(16 * 1024);
        self.outbound.reserve_capacity(requested);
        let capacity = if self.outbound.capacity() == 0 {
            match ready!(self.outbound.poll_capacity(cx)) {
                Some(Ok(capacity)) => capacity,
                Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
                None => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "HTTP 双流已关闭",
                    )));
                }
            }
        } else {
            self.outbound.capacity()
        };
        let len = requested.min(capacity);
        if len == 0 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.outbound
            .send_data(Bytes::copy_from_slice(&data[..len]), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.sent_eof {
            self.outbound
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
            self.sent_eof = true;
        }
        Poll::Ready(Ok(()))
    }
}

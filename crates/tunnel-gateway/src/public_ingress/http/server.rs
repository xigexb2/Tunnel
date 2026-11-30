//! 公网 HTTP 入口按明确协商的 HTTP 版本启动连接，并共享路由处理。

use super::{HEAD_TIMEOUT, MAX_BUFFER, MAX_HEADERS, Switched, proxy};
use crate::public_ingress::{IngressPeer, PublicIngress};
use anyhow::{Context, Result};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::{
    convert::Infallible,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    time::timeout,
};
use tunnel_storage::normalize_public_host;

const CONNECTION_LIFETIME: Duration = Duration::from_secs(3600);
const MAX_H2_STREAMS: u32 = 32;
const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[derive(Clone, Copy)]
pub(in crate::public_ingress) enum Alpn {
    Http1,
    Http2,
}

/// TLS 绑定 SNI 与 ALPN。明文入口按首帧区分 HTTP/1 和 HTTP/2 prior knowledge。
pub(in crate::public_ingress) async fn serve<I>(
    io: I,
    peer: IngressPeer,
    routing: Arc<PublicIngress>,
    tls: Option<(&str, Alpn)>,
) -> Result<()>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tls_host = tls
        .map(|(host, _)| normalize_public_host(host))
        .transpose()?
        .map(Arc::<str>::from);
    let switched = Arc::new(Mutex::new(None::<Switched>));
    let requests = service_fn(|request: hyper::Request<Incoming>| {
        let routing = routing.clone();
        let switched = switched.clone();
        let tls_host = tls_host.clone();
        async move {
            Ok::<_, Infallible>(
                proxy(
                    request,
                    peer,
                    &routing,
                    tls_host.as_deref(),
                    Some(&switched),
                )
                .await,
            )
        }
    });
    let mut incoming = Prefixed::new(io);
    let protocol = if let Some((_, alpn)) = tls {
        alpn
    } else {
        timeout(HEAD_TIMEOUT, incoming.detect())
            .await
            .context("识别 HTTP 版本超时")??
    };
    timeout(CONNECTION_LIFETIME, async {
        let io = TokioIo::new(incoming);
        match protocol {
            Alpn::Http1 => {
                // TLS 握手已选择 HTTP/1，只接受该版本并保留正常升级。
                hyper::server::conn::http1::Builder::new()
                    .max_buf_size(MAX_BUFFER)
                    .max_headers(MAX_HEADERS)
                    .timer(TokioTimer::new())
                    .header_read_timeout(HEAD_TIMEOUT)
                    .serve_connection(io, requests)
                    .with_upgrades()
                    .await?;
            }
            Alpn::Http2 => {
                hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .max_concurrent_streams(MAX_H2_STREAMS)
                    .max_header_list_size(MAX_BUFFER as u32)
                    .timer(TokioTimer::new())
                    .keep_alive_interval(Duration::from_secs(30))
                    .keep_alive_timeout(Duration::from_secs(15))
                    .serve_connection(io, requests)
                    .await?;
            }
        }
        let upgrade = switched.lock().ok().and_then(|mut slot| slot.take());
        if let Some(upgrade) = upgrade {
            upgrade.bridge().await?;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("HTTP 连接到达最长寿命")?
}

/// 明文检测只预读 HTTP/2 前言大小，所有原始字节交回相应解析器。
struct Prefixed<I> {
    inner: I,
    prefix: [u8; H2_PREFACE.len()],
    length: usize,
    position: usize,
}

impl<I> Prefixed<I> {
    fn new(inner: I) -> Self {
        Self {
            inner,
            prefix: [0; H2_PREFACE.len()],
            length: 0,
            position: 0,
        }
    }
}

impl<I: AsyncRead + Unpin> Prefixed<I> {
    async fn detect(&mut self) -> io::Result<Alpn> {
        while self.length < self.prefix.len() {
            let count = self.inner.read(&mut self.prefix[self.length..]).await?;
            self.length += count;
            if count == 0 || !H2_PREFACE.starts_with(&self.prefix[..self.length]) {
                return Ok(Alpn::Http1);
            }
        }
        Ok(Alpn::Http2)
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for Prefixed<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.position < self.length {
            let end = (self.position + buffer.remaining()).min(self.length);
            buffer.put_slice(&self.prefix[self.position..end]);
            self.position = end;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buffer)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for Prefixed<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

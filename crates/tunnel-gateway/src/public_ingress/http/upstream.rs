//! 在已经建立的工作流上使用 Pingora 的 HTTP/1 会话，禁止跨设备复用连接。

use async_trait::async_trait;
use pingora_core::protocols::{
    GetProxyDigest, GetSocketDigest, GetTimingDigest, Peek, Shutdown, SocketDigest, Ssl,
    TimingDigest, UniqueID, UniqueIDType, raw_connect::ProxyDigest,
};
use std::{
    fmt, io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tunnel_transport::Io;

static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

/// 普通 HTTP 仅有一个所有者。升级后读取仍由 Pingora 处理，写入交给另一方向。
#[derive(Clone)]
pub(super) struct Upstream {
    id: UniqueIDType,
    stream: Arc<Mutex<Box<dyn Io>>>,
}

impl Upstream {
    pub(super) fn new(stream: Box<dyn Io>) -> Self {
        Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed) as UniqueIDType,
            stream: Arc::new(Mutex::new(stream)),
        }
    }

    // 仅在同步轮询期间持锁，不跨越任何异步等待。
    fn poll<T>(&mut self, op: impl FnOnce(Pin<&mut dyn Io>) -> T) -> T {
        if let Some(mutex) = Arc::get_mut(&mut self.stream) {
            return op(Pin::new(
                &mut **mutex.get_mut().unwrap_or_else(|e| e.into_inner()),
            ));
        }
        let mut stream = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        op(Pin::new(&mut **stream))
    }
}

impl AsyncRead for Upstream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll(|io| io.poll_read(cx, buf))
    }
}

impl AsyncWrite for Upstream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll(|io| io.poll_write(cx, data))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(|io| io.poll_flush(cx))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(|io| io.poll_shutdown(cx))
    }
}

impl fmt::Debug for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Upstream").field(&self.id).finish()
    }
}

impl UniqueID for Upstream {
    fn id(&self) -> UniqueIDType {
        self.id
    }
}
#[async_trait]
impl Shutdown for Upstream {
    async fn shutdown(&mut self) {
        let _ = AsyncWriteExt::shutdown(self).await;
    }
}
impl Ssl for Upstream {}
impl Peek for Upstream {}
impl GetTimingDigest for Upstream {
    fn get_timing_digest(&self) -> Vec<Option<TimingDigest>> {
        vec![]
    }
}
impl GetSocketDigest for Upstream {
    fn get_socket_digest(&self) -> Option<Arc<SocketDigest>> {
        None
    }
}
impl GetProxyDigest for Upstream {
    fn get_proxy_digest(&self) -> Option<Arc<ProxyDigest>> {
        None
    }
}

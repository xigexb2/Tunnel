//! 收口时同步归还 UDP 套接字，QUIC 驱动正在排空也不会继续持有文件描述符。

use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, RwLock, Weak},
    task::{Context, Poll},
};

type Poller = Mutex<Option<Pin<Box<dyn UdpPoller>>>>;

#[derive(Debug)]
struct SocketState {
    socket: Option<Arc<dyn AsyncUdpSocket>>,
    pollers: Vec<Weak<Poller>>,
}

/// QUIC 驱动和监听租约共享的套接字，允许撤销时立即归还端口
#[derive(Debug)]
pub struct ReleasableSocket(RwLock<SocketState>);

impl ReleasableSocket {
    /// 接管运行时套接字，调用方不应另行保留底层套接字的强引用
    pub fn new(socket: Arc<dyn AsyncUdpSocket>) -> Arc<Self> {
        Arc::new(Self(RwLock::new(SocketState {
            socket: Some(socket),
            pollers: Vec::new(),
        })))
    }

    /// 同步撤销所有可写轮询器及套接字，允许重复调用
    pub fn release(&self) {
        let Ok(mut state) = self.0.write() else {
            return;
        };
        for poller in state.pollers.drain(..).filter_map(|entry| entry.upgrade()) {
            if let Ok(mut poller) = poller.lock() {
                *poller = None;
            }
        }
        state.socket = None;
    }

    fn with_socket<T>(&self, use_socket: impl FnOnce(&dyn AsyncUdpSocket) -> T) -> io::Result<T> {
        let state = self.0.read().map_err(|_| released())?;
        state.socket.as_deref().map(use_socket).ok_or_else(released)
    }
}

impl AsyncUdpSocket for ReleasableSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let mut state = self.0.write().ok();
        let inner = state
            .as_ref()
            .and_then(|state| state.socket.clone())
            .map(|socket| socket.create_io_poller());
        let poller = Arc::new(Mutex::new(inner));
        if let Some(state) = state.as_mut() {
            state.pollers.retain(|entry| entry.strong_count() != 0);
            state.pollers.push(Arc::downgrade(&poller));
        }
        Box::pin(ReleasablePoller(poller))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.with_socket(|socket| socket.try_send(transmit))?
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.with_socket(|socket| socket.poll_recv(cx, bufs, meta))?
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.with_socket(|socket| socket.local_addr())?
    }

    fn max_transmit_segments(&self) -> usize {
        self.with_socket(|socket| socket.max_transmit_segments())
            .unwrap_or(1)
    }

    fn max_receive_segments(&self) -> usize {
        self.with_socket(|socket| socket.max_receive_segments())
            .unwrap_or(1)
    }

    fn may_fragment(&self) -> bool {
        self.with_socket(|socket| socket.may_fragment())
            .unwrap_or(true)
    }
}

#[derive(Debug)]
struct ReleasablePoller(Arc<Poller>);

impl UdpPoller for ReleasablePoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut inner = self.0.lock().map_err(|_| released())?;
        inner
            .as_mut()
            .ok_or_else(released)?
            .as_mut()
            .poll_writable(cx)
    }
}

fn released() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "QUIC UDP 入口已释放")
}

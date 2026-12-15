//! 公网 Web 与短期 HTTP-01 监听串行交接端口，始终优先使用已有的业务套接字。

use super::{error_response, registry, respond};
use crate::public_ingress::http::headers;
use anyhow::{Context, Result};
use hyper::{Request, StatusCode, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{
    convert::Infallible,
    future::poll_fn,
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    task::Poll,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    runtime::Handle,
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};
use tunnel_transport::bind_tcp_listener;

const HTTP: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 80));
const MAX_CONNECTIONS: usize = 64;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// 端口池筛选时，临时校验监听可交接给 Web。独占 TCP 业务仍按系统端口占用判断。
pub fn can_share_web(address: SocketAddr) -> bool {
    address.is_ipv4() && address.port() == HTTP.port() && registry().listeners.temporary.is_some()
}

#[derive(Default)]
pub(super) struct Listeners {
    web: usize,
    web_http: usize,
    temporary: Option<Temporary>,
}

struct Temporary {
    socket: TcpListener,
    task: JoinHandle<()>,
    id: Arc<()>,
}

impl Listeners {
    pub(super) fn ensure_available(&mut self) -> Result<()> {
        if self.web_http > 0 || self.temporary.is_some() {
            return Ok(());
        }
        match bind_tcp_listener(HTTP) {
            Ok(socket) => self.start(socket),
            Err(error) if self.web > 0 => {
                tracing::warn!(%error, "无法单独绑定 HTTP-01 的 TCP 80，请保留域名和挑战路径转发到已有 Web 明文入口");
            }
            Err(error) => {
                return Err(error).context("HTTP-01 需要可用的 TCP 80 或已启动的 Web 明文转发入口");
            }
        }
        Ok(())
    }

    fn start(&mut self, socket: TcpListener) {
        let id = Arc::new(());
        let task = tokio::spawn(run(id.clone()));
        self.temporary = Some(Temporary { socket, task, id });
    }

    pub(super) fn stop(&mut self) -> Option<TcpListener> {
        let temporary = self.temporary.take()?;
        temporary.task.abort();
        Some(temporary.socket)
    }
}

/// 从预留开始计入 Web 端口。事务回滚、业务停用和监听任务退出统一归还端口。
pub(crate) struct WebListener {
    address: SocketAddr,
    socket: Option<TcpListener>,
}

impl WebListener {
    pub(crate) fn bind(address: SocketAddr) -> io::Result<Self> {
        let mut state = registry();
        let listeners = &mut state.listeners;
        let socket = if address.port() == HTTP.port() {
            let pending = listeners.stop();
            let socket = if address == HTTP
                && let Some(socket) = pending
            {
                socket
            } else {
                // 业务指定单一网卡时必须精确重绑，避免把业务扩展到通配地址。
                let restore = pending.is_some();
                drop(pending);
                match bind_tcp_listener(address) {
                    Ok(socket) => socket,
                    Err(error) => {
                        if restore && let Err(reason) = listeners.ensure_available() {
                            tracing::warn!(%reason, "恢复 HTTP-01 临时入口失败");
                        }
                        return Err(error);
                    }
                }
            };
            listeners.web_http += 1;
            socket
        } else {
            bind_tcp_listener(address)?
        };
        listeners.web += 1;
        Ok(Self {
            address,
            socket: Some(socket),
        })
    }

    pub(crate) fn socket(&self) -> &TcpListener {
        self.socket.as_ref().expect("仅在 Web 监听析构时移出套接字")
    }
}

impl Drop for WebListener {
    fn drop(&mut self) {
        let mut state = registry();
        let active = !state.entries.is_empty();
        let listeners = &mut state.listeners;
        listeners.web -= 1;
        if self.address.port() != HTTP.port() {
            return;
        }
        listeners.web_http -= 1;
        if !active || Handle::try_current().is_err() {
            // 必须在释放状态锁之前关闭，否则并发注册会看到端口仍被旧监听占用。
            drop(self.socket.take());
            return;
        }
        if self.address == HTTP
            && let Some(socket) = self.socket.take()
        {
            listeners.start(socket);
        } else {
            drop(self.socket.take());
            if let Err(error) = listeners.ensure_available() {
                tracing::warn!(%error, "Web 入口关闭后恢复 HTTP-01 临时监听失败");
            }
        }
    }
}

/// 套接字仅由注册表持有。每轮轮询时短暂借用，注销和业务接管无需等待后台任务结束。
async fn accept(id: &Arc<()>) -> Option<io::Result<(TcpStream, SocketAddr)>> {
    poll_fn(|cx| {
        let state = registry();
        let Some(current) = &state.listeners.temporary else {
            return Poll::Ready(None);
        };
        if !Arc::ptr_eq(id, &current.id) {
            return Poll::Ready(None);
        }
        current.socket.poll_accept(cx).map(Some)
    })
    .await
}

async fn run(id: Arc<()>) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            incoming = accept(&id), if tasks.len() < MAX_CONNECTIONS => match incoming {
                None => return,
                Some(Ok((socket, _))) => {
                    tasks.spawn(async move {
                        let _ = timeout(REQUEST_TIMEOUT, serve(socket)).await;
                    });
                }
                Some(Err(error)) => {
                    tracing::debug!(%error, "HTTP-01 临时入口接受连接失败");
                    sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = tasks.join_next() => {}
        }
    }
}

async fn serve(socket: TcpStream) {
    let service = service_fn(|mut request: Request<Incoming>| async move {
        let response = match headers::authority(&mut request, false) {
            Ok(host) => respond(&host, request.method(), request.uri()).await,
            Err(_) => None,
        };
        Ok::<_, Infallible>(response.unwrap_or_else(|| error_response(StatusCode::NOT_FOUND)))
    });
    let _ = http1::Builder::new()
        .keep_alive(false)
        .max_headers(48)
        .max_buf_size(16 * 1024)
        .serve_connection(TokioIo::new(socket), service)
        .await;
}

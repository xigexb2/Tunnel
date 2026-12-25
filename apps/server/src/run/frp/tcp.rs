//! 复用 FRP 控制监听上的 HTTP 与 HTTPS，并保留识别时预读的字节
//!
//! 创建时间：2026-12-11T22:12:28+08:00
//! 版本：0.0.1
//! 作者：xigexb

use super::{BoxStream, Business};
use crate::run::frp_transport::{AcceptedStream, HANDSHAKE_TIMEOUT, TLS_HANDSHAKE, Transport};
use anyhow::{Context, Result, ensure};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc},
    task::JoinSet,
    time::{Instant, timeout_at},
};
use tunnel_gateway::global_security_allows;
use tunnel_session::State;
use tunnel_storage::SecurityProtocol;

/// 匹配完整的 FRP WebSocket 路径，避免抢占前缀相同的普通 HTTP 业务。
const WEBSOCKET_PREFIX: &[u8] = b"GET /~!frp ";
/// 上游 HTTP 复用器识别的三字节前缀
const HTTP_PREFIXES: &[&[u8; 3]] = &[
    b"GET", b"HEA", b"POS", b"PUT", b"DEL", b"CON", b"OPT", b"TRA", b"PAT", b"PRI",
];
/// 明文 HTTP/2 客户端前言
const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// 同时识别首部的 TCP 连接数上限
const MAX_TCP_CLASSIFIERS: usize = 256;
/// 同时运行的 FRP TCP 承载数上限
const MAX_TCP_CARRIERS: usize = 256;

#[derive(Clone, Copy, Default)]
pub(super) struct SharedPorts {
    http: bool,
    https: bool,
}

impl SharedPorts {
    /// 校验域名业务监听配置并记录与控制端点完全相同的 HTTP、HTTPS 入口
    pub(super) fn from_endpoints(
        control: Option<SocketAddr>,
        http: Option<SocketAddr>,
        https: Option<SocketAddr>,
        tcpmux: Option<SocketAddr>,
    ) -> Result<Self> {
        let endpoints = [
            ("FRP HTTP", http, true),
            ("FRP HTTPS", https, true),
            ("FRP TCPMUX", tcpmux, false),
        ];
        for (index, (name, address, can_share)) in endpoints.into_iter().enumerate() {
            let Some(address) = address else { continue };
            ensure!(address.port() != 0, "{name} 业务入口必须指定非零端口");
            let shared = can_share && Some(address) == control;
            ensure!(
                shared || control.is_none_or(|control| !overlaps(control, address)),
                "{name} 业务入口 {address} 与 FRP 控制入口冲突"
            );
            for (other_name, other, other_can_share) in endpoints.into_iter().take(index) {
                if let Some(other) = other {
                    ensure!(
                        (shared && other_can_share && Some(other) == control)
                            || !overlaps(other, address),
                        "{name} 业务入口 {address} 与 {other_name} 业务入口 {other} 冲突"
                    );
                }
            }
        }
        Ok(Self {
            http: http.is_some() && http == control,
            https: https.is_some() && https == control,
        })
    }
}

/// 检查固定端口的同地址、通配地址与双栈绑定冲突
fn overlaps(left: SocketAddr, right: SocketAddr) -> bool {
    if left.port() == 0 || left.port() != right.port() {
        return false;
    }
    let left = left.ip().to_canonical();
    let right = right.ip().to_canonical();
    left == right
        || (left.is_ipv6() && left.is_unspecified())
        || (right.is_ipv6() && right.is_unspecified())
        || (left.is_ipv4() && right.is_ipv4() && (left.is_unspecified() || right.is_unspecified()))
}

enum Purpose {
    Control { websocket: bool },
    Http,
    Https,
}

/// 接收控制端口的 TCP 连接，协议识别和已识别连接分别限制并发数
pub(super) async fn run(
    listener: Option<TcpListener>,
    mut incoming: mpsc::Receiver<TcpStream>,
    transport: Transport,
    streams: mpsc::Sender<AcceptedStream>,
    business: Arc<Business>,
    shared: SharedPorts,
    state: Arc<State>,
) -> Result<()> {
    let classifiers = Arc::new(Semaphore::new(MAX_TCP_CLASSIFIERS));
    let carriers = Arc::new(Semaphore::new(MAX_TCP_CARRIERS));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            Some(result) = connections.join_next() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "FRP TCP 连接任务异常退出");
                }
            }
            accepted = accept_control(listener.as_ref(), &mut incoming) => {
                let (socket, legacy) = accepted?;
                let Ok(peer) = socket.peer_addr() else { continue };
                let local_port = socket.local_addr()?.port();
                if !global_security_allows(&state, peer.ip(), SecurityProtocol::Tcp, local_port).await? {
                    tracing::debug!(source = %peer, local_port, "全局安全组拒绝 FRP TCP 入口连接");
                    continue;
                }
                let Ok(classifier) = classifiers.clone().try_acquire_owned() else { continue };
                let carriers = carriers.clone();
                let transport = if legacy { transport.clone() } else { transport.clone().managed_only() };
                let shared = if legacy { shared } else { SharedPorts::default() };
                let streams = streams.clone();
                let business = business.clone();
                connections.spawn(async move {
                    let result = async {
                        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
                        let local = socket.local_addr()?;
                        let (purpose, socket) = timeout_at(deadline, classify(socket, shared))
                            .await
                            .context("FRP TCP 入口协议识别超时")??;
                        drop(classifier);
                        match purpose {
                            Purpose::Http => business.serve_shared_http(socket, peer).await,
                            Purpose::Https => business.serve_shared_https(socket, peer, local).await,
                            Purpose::Control { websocket } => {
                                let _permit = carriers.try_acquire_owned().context("FRP TCP 承载已达上限")?;
                                transport.serve_tcp(socket, peer, local, streams, websocket, deadline).await
                            }
                        }
                    }.await;
                    if let Err(error) = result {
                        tracing::debug!(%peer, %error, "FRP TCP 连接结束");
                    }
                });
            }
        }
    }
}

/// 共享控制口已按协议预分类，独立旧入口仍支持 FRP 业务端口复用。
async fn accept_control(
    listener: Option<&TcpListener>,
    incoming: &mut mpsc::Receiver<TcpStream>,
) -> Result<(TcpStream, bool)> {
    let legacy = async {
        match listener {
            Some(socket) => tunnel_transport::accept_tcp(socket).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        item = incoming.recv() => Ok((item.context("FRP 共享队列已关闭")?, false)),
        item = legacy => Ok((item.context("接受 FRP TCP 连接")?.0, true)),
    }
}

/// 识别上游 FRP 的端口复用规则，移交时重放完整原始字节流
async fn classify(stream: TcpStream, shared: SharedPorts) -> Result<(Purpose, BoxStream)> {
    let mut io = Prefixed::new(stream);
    let first = io.read_prefix(1).await?[0];
    let mut purpose = Purpose::Control { websocket: false };
    if shared.https && first == TLS_HANDSHAKE {
        // 标准 TLS 交给 HTTPS 透传，带 0x17 标记的 TLS 保留给 FRP。
        purpose = Purpose::Https;
    } else if !shared.http {
        purpose = Purpose::Control {
            websocket: first == b'G',
        };
    } else if HTTP_PREFIXES.iter().any(|prefix| prefix[0] == first) {
        let prefix = io.read_prefix(3).await?;
        if prefix == b"PRI" {
            ensure!(
                io.read_prefix(HTTP2_PREFACE.len()).await? == HTTP2_PREFACE,
                "FRP HTTP/2 前言无效"
            );
            purpose = Purpose::Http;
        } else if HTTP_PREFIXES.iter().any(|method| prefix == *method) {
            // FRP 固定 WebSocket 路径优先于 HTTP 域名代理。
            purpose = Purpose::Http;
            if prefix == b"GET" {
                for length in 4..=WEBSOCKET_PREFIX.len() {
                    if !WEBSOCKET_PREFIX.starts_with(io.read_prefix(length).await?) {
                        return Ok((purpose, Box::new(io)));
                    }
                }
                purpose = Purpose::Control { websocket: true };
            }
        }
    }
    Ok((purpose, Box::new(io)))
}

/// 保存预读字节，之后先重放前缀再直接读取套接字
struct Prefixed {
    stream: TcpStream,
    prefix: [u8; HTTP2_PREFACE.len()],
    length: usize,
    position: usize,
}

impl Prefixed {
    /// 包装一个尚未读取字节的入口套接字
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            prefix: [0; HTTP2_PREFACE.len()],
            length: 0,
            position: 0,
        }
    }

    /// 补齐识别需要的前缀，并保留已读取的字节
    async fn read_prefix(&mut self, length: usize) -> io::Result<&[u8]> {
        self.stream
            .read_exact(&mut self.prefix[self.length..length])
            .await?;
        self.length = length;
        Ok(&self.prefix[..length])
    }
}

impl AsyncRead for Prefixed {
    /// 重放预读前缀后继续读取套接字
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.position < self.length {
            let end = (self.position + buffer.remaining()).min(self.length);
            buffer.put_slice(&self.prefix[self.position..end]);
            self.position = end;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for Prefixed {
    /// 将写入直接交给套接字
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }

    /// 刷新底层套接字
    fn poll_flush(mut self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    /// 关闭套接字的写入方向
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

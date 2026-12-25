//! 接入 FRP v0.72.0 传输，并把 FRP 业务代理纳入 Tunnel 端口池。

mod args;
mod auth;
mod business;
mod control;
mod nat;
mod oidc;
mod proxy;
mod rate;
mod session;
mod tcp;

pub(super) use args::FrpArgs;

use super::{
    frp_ingress::FrpIngress,
    frp_transport::{AcceptedStream, Carrier, Transport},
    frp_udp_transport::{FrpKcpListener, FrpQuicListener},
};
use anyhow::{Context, Result};
use auth::Authenticator;
use business::Business;
use proxy::ProxyNames;
use session::Registry;
use std::{
    future::pending,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;
use tunnel_session::State;

type BoxStream = Box<dyn tunnel_transport::Io>;

const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_WIRE_STREAMS: usize = 1024;
const MAX_POOLED_VISITORS: usize = 1024;
const ACCEPT_QUEUE: usize = 128;

pub(super) struct FrpListener(Option<ActiveListener>);

struct ActiveListener {
    tcp: Option<TcpListener>,
    shared_tx: mpsc::Sender<tokio::net::TcpStream>,
    shared_rx: mpsc::Receiver<tokio::net::TcpStream>,
    kcp: Option<FrpKcpListener>,
    shared_kcp: Option<FrpKcpListener>,
    quic: Option<FrpQuicListener>,
    transport: Transport,
    service: Arc<Service>,
    shared: tcp::SharedPorts,
}

struct Service {
    args: FrpArgs,
    auth: Authenticator,
    settings: tunnel_management::compat_clients::CompatClients,
    registry: Registry,
    nat: nat::NatRendezvous,
    proxy_names: ProxyNames,
    visitor_slots: Arc<Semaphore>,
    shutdown: CancellationToken,
    ingress: Arc<FrpIngress>,
    business: Arc<Business>,
}

impl FrpListener {
    /// 绑定已验证参数指定的监听套接字。
    pub(super) async fn bind(
        mut args: FrpArgs,
        ingress: Option<Arc<FrpIngress>>,
        settings: tunnel_management::compat_clients::CompatClients,
    ) -> Result<Self> {
        let Some(args::Prepared { auth, tls, shared }) = args.prepared.take() else {
            return Ok(Self(None));
        };
        let ingress = ingress.context("FRP 端口池入口未初始化")?;
        let tcp = if args.legacy_tcp_listener {
            Some(
                TcpListener::bind(args.frp_control)
                    .await
                    .with_context(|| format!("绑定 FRP 控制入口 {}", args.frp_control))?,
            )
        } else {
            None
        };
        let (shared_tx, shared_rx) = mpsc::channel(ACCEPT_QUEUE);
        let kcp = match args.frp_kcp {
            Some(address) => Some(FrpKcpListener::bind(address).await?),
            None => None,
        };
        let quic = args
            .frp_quic
            .map(|address| FrpQuicListener::bind(address, &tls))
            .transpose()?;
        let transport = Transport::new(tls, args.frp_tls_force, args.frp_tcp_mux);
        let business = Business::new(&args, ingress.clone());
        tracing::info!(
            legacy_control = ?tcp.as_ref().map(TcpListener::local_addr),
            wire = ?args.frp_wire_protocol,
            "FRP 兼容入口已启用"
        );
        Ok(Self(Some(ActiveListener {
            tcp,
            shared_tx,
            shared_rx,
            kcp,
            shared_kcp: None,
            quic,
            transport,
            shared,
            service: Arc::new(Service {
                args,
                auth,
                settings,
                registry: Registry::default(),
                nat: nat::NatRendezvous::default(),
                proxy_names: ProxyNames::default(),
                visitor_slots: Arc::new(Semaphore::new(MAX_POOLED_VISITORS)),
                shutdown: CancellationToken::new(),
                ingress,
                business,
            }),
        })))
    }

    /// 绑定与原生中继共享的 KCP 入口。FRP 关闭时由原生监听器独立接收。
    pub(super) async fn bind_shared_kcp(
        &mut self,
        address: SocketAddr,
        tuning: tunnel_transport::RelayTransportTuning,
    ) -> Result<Option<mpsc::Receiver<(tokio::io::DuplexStream, SocketAddr)>>> {
        let Some(listener) = &mut self.0 else {
            return Ok(None);
        };
        let (sender, receiver) = mpsc::channel(ACCEPT_QUEUE);
        let mut shared = FrpKcpListener::bind(address).await?;
        shared.share(sender, tuning);
        listener.shared_kcp = Some(shared);
        Ok(Some(receiver))
    }

    /// 向统一 TCP 控制入口提供本代次有界的 FRP 接收队列。
    pub(super) fn shared(&self) -> Option<mpsc::Sender<tokio::net::TcpStream>> {
        self.0.as_ref().map(|listener| listener.shared_tx.clone())
    }

    pub(super) async fn run(self, state: Arc<State>, shutdown: CancellationToken) -> Result<()> {
        let Some(listener) = self.0 else {
            shutdown.cancelled().await;
            return Ok(());
        };
        listener.run(state, shutdown).await
    }
}

impl ActiveListener {
    async fn run(self, state: Arc<State>, shutdown: CancellationToken) -> Result<()> {
        let (streams, accepted) = mpsc::channel(ACCEPT_QUEUE);
        let kcp = async {
            match self.kcp {
                Some(listener) => {
                    listener
                        .run(state.clone(), self.transport.clone(), streams.clone())
                        .await
                }
                None => pending().await,
            }
        };
        let quic = async {
            match self.quic {
                Some(listener) => listener.run(state.clone(), streams.clone()).await,
                None => pending().await,
            }
        };
        let shared_kcp = async {
            match self.shared_kcp {
                Some(listener) => {
                    listener
                        .run(
                            state.clone(),
                            self.transport.clone().managed_only(),
                            streams.clone(),
                        )
                        .await
                }
                None => pending().await,
            }
        };
        let service = self.service;
        let mut wire = std::pin::pin!(run_streams(accepted, service.clone()));
        let result = tokio::select! {
            biased;
            _ = shutdown.cancelled() => Ok(()),
            result = tcp::run(self.tcp, self.shared_rx, self.transport.clone(), streams.clone(), service.business.clone(), self.shared, state.clone()) => result,
            result = kcp => result,
            result = shared_kcp => result,
            result = quic => result,
            result = &mut wire => return result,
        };
        service.shutdown.cancel();
        wire.await?;
        result
    }
}

async fn run_streams(
    mut accepted: mpsc::Receiver<AcceptedStream>,
    service: Arc<Service>,
) -> Result<()> {
    let capacity = Arc::new(Semaphore::new(MAX_WIRE_STREAMS));
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = service.shutdown.cancelled() => break,
            Some(result) = streams.join_next() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "FRP 协议任务异常退出");
                }
            }
            stream = accepted.recv() => {
                let Some(stream) = stream else {
                    service.shutdown.cancel();
                    break;
                };
                let Ok(permit) = capacity.clone().try_acquire_owned() else {
                    continue;
                };
                let service = service.clone();
                streams.spawn(async move {
                    let AcceptedStream { io, peer, local, carrier, peer_certificate, cert_trusted_for_legacy } = stream;
                    let stream = Box::new(LimitedStream { io, _permit: permit });
                    let origin = TransportOrigin { peer, local, carrier, peer_certificate, cert_trusted_for_legacy };
                    if let Err(error) = service.handle(stream, origin).await {
                        tracing::debug!(%peer, %error, "FRP 协议连接结束");
                    }
                });
            }
        }
    }
    drop(accepted);
    while let Some(result) = streams.join_next().await {
        if let Err(error) = result {
            tracing::warn!(%error, "回收 FRP 协议任务失败");
        }
    }
    Ok(())
}

struct TransportOrigin {
    peer: SocketAddr,
    local: SocketAddr,
    carrier: Option<Carrier>,
    peer_certificate: Option<String>,
    cert_trusted_for_legacy: bool,
}

impl TransportOrigin {
    fn same_carrier(&self, other: &Self) -> bool {
        match (&self.carrier, &other.carrier) {
            (Some(left), Some(right)) => left.id() == right.id(),
            _ => false,
        }
    }

    fn owns_work(&self, other: &Self) -> bool {
        if self.peer_certificate != other.peer_certificate {
            return false;
        }
        match (&self.carrier, &other.carrier) {
            (None, None) => self.peer.ip() == other.peer.ip(),
            _ => self.same_carrier(other),
        }
    }
}

// 流进入工作池后仍占用全局名额，直到控制连接或数据转发释放它。
struct LimitedStream {
    io: BoxStream,
    _permit: OwnedSemaphorePermit,
}

impl AsyncRead for LimitedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for LimitedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

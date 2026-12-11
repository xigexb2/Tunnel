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

pub(super) use args::FrpArgs;

use super::{
    frp_ingress::{FrpIdentity, FrpIngress},
    frp_transport::{AcceptedStream, Carrier, Transport, build_tls_config},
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

type BoxStream = Box<dyn tunnel_transport::Io>;

const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TCP_CARRIERS: usize = 256;
const MAX_WIRE_STREAMS: usize = 1024;
const MAX_POOLED_VISITORS: usize = 1024;
const ACCEPT_QUEUE: usize = 128;

pub(super) struct FrpListener(Option<ActiveListener>);

struct ActiveListener {
    tcp: TcpListener,
    kcp: Option<FrpKcpListener>,
    quic: Option<FrpQuicListener>,
    transport: Transport,
    service: Arc<Service>,
}

struct Service {
    args: FrpArgs,
    auth: Authenticator,
    registry: Registry,
    nat: nat::NatRendezvous,
    proxy_names: ProxyNames,
    visitor_slots: Arc<Semaphore>,
    shutdown: CancellationToken,
    ingress: Arc<FrpIngress>,
    business: Arc<Business>,
}

impl FrpListener {
    pub(super) async fn bind(args: FrpArgs, ingress: Option<Arc<FrpIngress>>) -> Result<Self> {
        if !args.frp_enabled {
            return Ok(Self(None));
        }
        let ingress = ingress.context("启用 FRP 时需要配置 --frp-provider")?;
        let auth = Authenticator::load(&args)?;
        let tls = build_tls_config(
            args.frp_tls_cert_file.as_deref(),
            args.frp_tls_key_file.as_deref(),
            args.frp_tls_trusted_ca_file.as_deref(),
        )?;
        let tcp = TcpListener::bind(args.frp_control)
            .await
            .with_context(|| format!("绑定 FRP 控制入口 {}", args.frp_control))?;
        let kcp = match args.frp_kcp {
            Some(address) => Some(FrpKcpListener::bind(address).await?),
            None => None,
        };
        let quic = args
            .frp_quic
            .map(|address| FrpQuicListener::bind(address, &tls))
            .transpose()?;
        let transport = Transport::new(
            tls,
            args.frp_tls_force || args.frp_tls_trusted_ca_file.is_some(),
            args.frp_tcp_mux,
        );
        let business = Business::new(
            args.frp_http,
            args.frp_https,
            args.frp_tcpmux,
            args.frp_subdomain_host.clone(),
            args.frp_tcpmux_passthrough,
            ingress.clone(),
        )?;
        tracing::info!(
            address = %tcp.local_addr()?,
            wire = ?args.frp_wire_protocol,
            "FRP 兼容入口已启用"
        );
        Ok(Self(Some(ActiveListener {
            tcp,
            kcp,
            quic,
            transport,
            service: Arc::new(Service {
                args,
                auth,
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

    pub(super) async fn run(self, shutdown: CancellationToken) -> Result<()> {
        let Some(listener) = self.0 else {
            shutdown.cancelled().await;
            return Ok(());
        };
        listener.run(shutdown).await
    }
}

impl ActiveListener {
    async fn run(self, shutdown: CancellationToken) -> Result<()> {
        let (streams, accepted) = mpsc::channel(ACCEPT_QUEUE);
        let kcp = async {
            match self.kcp {
                Some(listener) => listener.run(self.transport.clone(), streams.clone()).await,
                None => pending().await,
            }
        };
        let quic = async {
            match self.quic {
                Some(listener) => listener.run(streams.clone()).await,
                None => pending().await,
            }
        };
        let service = self.service;
        let mut wire = std::pin::pin!(run_streams(accepted, service.clone()));
        let result = tokio::select! {
            biased;
            _ = shutdown.cancelled() => Ok(()),
            result = run_tcp(self.tcp, self.transport.clone(), streams.clone()) => result,
            result = kcp => result,
            result = quic => result,
            result = &mut wire => return result,
        };
        service.shutdown.cancel();
        wire.await?;
        result
    }
}

async fn run_tcp(
    listener: TcpListener,
    transport: Transport,
    streams: mpsc::Sender<AcceptedStream>,
) -> Result<()> {
    let mut carriers = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            Some(result) = carriers.join_next() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "FRP TCP 传输任务异常退出");
                }
            }
            accepted = listener.accept() => {
                let (stream, peer) = accepted.context("接受 FRP TCP 连接")?;
                if carriers.len() >= MAX_TCP_CARRIERS {
                    continue;
                }
                let transport = transport.clone();
                let streams = streams.clone();
                carriers.spawn(async move {
                    if let Err(error) = transport.serve(Box::new(stream), peer, streams).await {
                        tracing::debug!(%peer, %error, "FRP TCP 传输连接结束");
                    }
                });
            }
        }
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
                    let AcceptedStream { io, peer, carrier } = stream;
                    let stream = Box::new(LimitedStream { io, _permit: permit });
                    let origin = TransportOrigin { peer, carrier };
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
    carrier: Option<Carrier>,
}

impl TransportOrigin {
    fn same_carrier(&self, other: &Self) -> bool {
        match (&self.carrier, &other.carrier) {
            (Some(left), Some(right)) => left.id() == right.id(),
            _ => false,
        }
    }

    fn owns_work(&self, other: &Self) -> bool {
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

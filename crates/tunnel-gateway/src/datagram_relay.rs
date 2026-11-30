//! 独立的 QUIC 和 KCP 监听仅允许提供端绑定一次性工作票据。

use crate::{
    ServerHooks, Tls, WorkOrigin, WorkTransport, bind,
    work_mux::{self, AuthorizedWork, WorkSession},
};
use anyhow::{Context, Result, ensure};
use quinn::{Connection, Endpoint};
use rustls::pki_types::CertificateDer;
use std::{future::pending, net::SocketAddr, sync::Arc};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
use tokio_kcp::KcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{Request as HttpRequest, Response as HttpResponse},
        http::{HeaderValue, StatusCode},
    },
};
use tunnel_pki as pki;
use tunnel_protocol::{RELAY, SUBPROTOCOL, snapshot::WorkBinding};
use tunnel_session::{DeviceUse, State};
use tunnel_storage as store;
use tunnel_transport::{
    self as wire, Io, KcpIo, QuicStream, RelayTransportTuning, TransportTokenGate,
};

mod slot;
pub(super) use slot::RelayStream;

const MAX_QUIC_CONNECTIONS: usize = 512;
const MAX_RELAY_STREAMS: usize = 1024;

pub struct RelayListeners {
    quic: Option<Endpoint>,
    kcp: Option<KcpListener>,
    config: QuicTuning,
}

#[derive(Clone, Copy)]
struct QuicTuning {
    transport: RelayTransportTuning,
    max_streams: u16,
}

impl QuicTuning {
    fn server_config(self, tls: &Tls) -> Result<quinn::ServerConfig> {
        wire::quic_server_config_with_tuning(&tls.authenticated, self.transport, self.max_streams)
    }
}

impl RelayListeners {
    pub async fn bind(
        quic: Option<SocketAddr>,
        kcp: Option<SocketAddr>,
        tls: &Tls,
    ) -> Result<Self> {
        Self::bind_with_tuning(quic, kcp, tls, RelayTransportTuning::default(), 256).await
    }

    pub async fn bind_with_tuning(
        quic: Option<SocketAddr>,
        kcp: Option<SocketAddr>,
        tls: &Tls,
        tuning: RelayTransportTuning,
        quic_max_streams: u16,
    ) -> Result<Self> {
        tuning.validate()?;
        let options = QuicTuning {
            transport: tuning,
            max_streams: quic_max_streams,
        };
        let quic = quic
            .map(|address| {
                let config = options.server_config(tls)?;
                let endpoint = Endpoint::server(config, address).context("绑定 QUIC 中继入口")?;
                tracing::info!(address = %endpoint.local_addr()?, "QUIC 中继已绑定");
                Ok::<_, anyhow::Error>(endpoint)
            })
            .transpose()?;
        let kcp = if let Some(address) = kcp {
            let listener = wire::kcp_listener_with_tuning(address, tuning)
                .await
                .context("绑定 KCP 中继入口")?;
            tracing::info!(address = %listener.local_addr()?, "KCP 中继已绑定");
            Some(listener)
        } else {
            None
        };
        Ok(Self {
            quic,
            kcp,
            config: options,
        })
    }

    pub async fn run(
        self,
        state: Arc<State>,
        tls: watch::Receiver<Tls>,
        token: TransportTokenGate,
    ) -> Result<()> {
        self.run_with_hooks(state, tls, token, ServerHooks::default())
            .await
    }

    /// 将相同的工作准入配置用于 QUIC 和 KCP
    pub async fn run_with_hooks(
        self,
        state: Arc<State>,
        tls: watch::Receiver<Tls>,
        token: TransportTokenGate,
        hooks: ServerHooks,
    ) -> Result<()> {
        let streams = Arc::new(Semaphore::new(MAX_RELAY_STREAMS));
        tokio::try_join!(
            run_quic(
                self.quic,
                state.clone(),
                tls.clone(),
                streams.clone(),
                token.clone(),
                hooks.clone(),
                self.config,
            ),
            run_kcp(self.kcp, state, tls, streams, token, hooks),
        )?;
        Ok(())
    }
}

async fn run_quic(
    endpoint: Option<Endpoint>,
    state: Arc<State>,
    mut tls: watch::Receiver<Tls>,
    streams: Arc<Semaphore>,
    token: TransportTokenGate,
    hooks: ServerHooks,
    tuning: QuicTuning,
) -> Result<()> {
    let Some(endpoint) = endpoint else {
        return pending().await;
    };
    let connections = Arc::new(Semaphore::new(MAX_QUIC_CONNECTIONS));
    let mut tasks = JoinSet::new();
    let mut expires = tls.borrow().expires_at;
    loop {
        tokio::select! {
            biased;
            changed = tls.changed() => {
                changed.context("中继证书发布通道已结束")?;
                let config = tls.borrow_and_update();
                endpoint.set_server_config(Some(tuning.server_config(&config)?));
                expires = config.expires_at;
            }
            incoming = endpoint.accept() => {
                let incoming = incoming.context("QUIC 中继入口已关闭")?;
                // 验证回程地址后再分配握手和连接资源。
                if incoming.may_retry() {
                    if let Err(error) = incoming.retry() {
                        tracing::debug!(%error, "QUIC 中继重试失败");
                    }
                    continue;
                }
                let Ok(permit) = connections.clone().try_acquire_owned() else {
                    incoming.refuse();
                    continue;
                };
                let state = state.clone();
                let streams = streams.clone();
                let token = token.clone();
                let hooks = hooks.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let result = async {
                        ensure!(expires > pki::now(), "服务端证书已过期");
                        let connection = timeout(state.relay_handshake_timeout, incoming).await??;
                        quic_connection(connection, state, expires, streams, token, hooks).await
                    }.await;
                    if let Err(error) = result {
                        tracing::debug!(%error, "QUIC 中继连接已结束");
                    }
                });
            }
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::error!(%error, "QUIC 中继任务异常退出");
            },
        }
    }
}

async fn quic_connection(
    connection: Connection,
    state: Arc<State>,
    expires: i64,
    slots: Arc<Semaphore>,
    token: TransportTokenGate,
    hooks: ServerHooks,
) -> Result<()> {
    let certificates = connection
        .peer_identity()
        .context("QUIC 缺少提供端证书")?
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| anyhow::anyhow!("QUIC 提供端证书类型无效"))?;
    let fingerprint = pki::fingerprint(certificates.first().context("QUIC 证书链为空")?.as_ref());
    let device_use = super::device_stream::certificate_use(&state, &fingerprint).await?;
    let fingerprint = Arc::<str>::from(fingerprint);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = device_use.cancelled() => {
                connection.close(0_u8.into(), "设备已吊销".as_bytes());
                return Ok(());
            }
            stream = connection.accept_bi() => {
                let (send, recv) = stream?;
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                let state = state.clone();
                let fingerprint = fingerprint.clone();
                let device_use = device_use.clone();
                let token = token.clone();
                let hooks = hooks.clone();
                let source = connection.remote_address();
                tasks.spawn(async move {
                    let stream = Box::new(RelayStream::new(QuicStream::new(send, recv), permit));
                    let origin = WorkOrigin { hooks: &hooks, source, transport: WorkTransport::Quic };
                    if let Err(error) = bind_stream(stream, state, &fingerprint, expires, device_use, &token, origin).await {
                        tracing::debug!(%error, "QUIC 工作流已结束");
                    }
                });
            }
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::error!(%error, "QUIC 工作流任务异常退出");
            }
        }
    }
}

async fn run_kcp(
    listener: Option<KcpListener>,
    state: Arc<State>,
    tls: watch::Receiver<Tls>,
    slots: Arc<Semaphore>,
    token: TransportTokenGate,
    hooks: ServerHooks,
) -> Result<()> {
    let Some(mut listener) = listener else {
        return pending().await;
    };
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, source) = accepted.context("KCP 中继接入失败")?;
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                let config = tls.borrow().clone();
                let state = state.clone();
                let token = token.clone();
                let hooks = hooks.clone();
                tasks.spawn(async move {
                    let result = async {
                        ensure!(config.expires_at > pki::now(), "服务端证书已过期");
                        let tls = timeout(state.relay_handshake_timeout, TlsAcceptor::from(config.authenticated).accept(KcpIo::new(stream))).await??;
                        let peer = tls.get_ref().1.peer_certificates().and_then(|chain| chain.first())
                            .context("KCP 缺少提供端证书")?;
                        let fingerprint = pki::fingerprint(peer.as_ref());
                        let device_use = super::device_stream::certificate_use(&state, &fingerprint).await?;
                        let origin = WorkOrigin { hooks: &hooks, source, transport: WorkTransport::Kcp };
                        bind_stream(Box::new(RelayStream::new(tls, permit)), state, &fingerprint, config.expires_at, device_use, &token, origin).await
                    }.await;
                    if let Err(error) = result {
                        tracing::debug!(%error, "KCP 工作连接已结束");
                    }
                });
            }
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::error!(%error, "KCP 中继任务异常退出");
            }
        }
    }
}

async fn bind_stream(
    stream: Box<dyn Io>,
    state: Arc<State>,
    fingerprint: &str,
    server_expires: i64,
    device_use: DeviceUse,
    token: &TransportTokenGate,
    origin: WorkOrigin<'_>,
) -> Result<()> {
    ensure!(server_expires > pki::now(), "服务端证书已过期");
    let stream: Box<dyn Io> = Box::new(super::device_stream::DeviceStream::new(
        stream,
        device_use.clone(),
    ));
    let mut work = work_mux::Upgrade::default();
    #[expect(clippy::result_large_err)]
    let handshake = |req: &HttpRequest, mut res: HttpResponse| {
        if req.uri().path() != RELAY
            || req.uri().query().is_some()
            || req
                .headers()
                .get("sec-websocket-protocol")
                .is_none_or(|value| value != SUBPROTOCOL)
            || !token.authorizes(req.headers())
        {
            let mut rejected = tokio_tungstenite::tungstenite::http::Response::new(None);
            *rejected.status_mut() = StatusCode::FORBIDDEN;
            return Err(rejected);
        }
        super::protocol_version::respond(req.headers(), &mut res)?;
        work = work_mux::respond(
            req.headers(),
            &mut res,
            matches!(origin.transport, WorkTransport::Kcp),
        )?;
        res.headers_mut().insert(
            "sec-websocket-protocol",
            HeaderValue::from_static(SUBPROTOCOL),
        );
        Ok(res)
    };

    let stream = timeout(
        state.relay_handshake_timeout,
        accept_hdr_async_with_config(stream, handshake, Some(wire::limits())),
    )
    .await??;
    let mut socket =
        wire::Socket::websocket(stream).with_relay_compression(work.features.compression);
    if work.features.multiplex {
        let (device, expires) = store::authorize(&state.db, fingerprint).await?;
        return work_mux::serve(
            state,
            socket,
            token,
            WorkSession {
                identity: AuthorizedWork {
                    device,
                    fingerprint: fingerprint.to_owned(),
                    device_use,
                    expires: expires.min(server_expires),
                },
                authorization: work.authorization,
                compression: work.features.compression,
                hooks: origin.hooks.clone(),
                source: origin.source,
                transport: origin.transport,
            },
        )
        .await;
    }
    let binding = WorkBinding::from_request(wire::receive(&mut socket).await?)
        .context("中继入口只接受工作连接绑定")?;
    let (device, expires) = store::authorize(&state.db, fingerprint).await?;
    bind(
        state,
        socket,
        device,
        fingerprint,
        binding,
        (expires.min(server_expires), device_use),
        origin,
    )
    .await
}

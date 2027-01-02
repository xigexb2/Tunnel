//! XTCP 信令和 QUIC 直连。连接建立前的失败可由同一映射的中继接管

mod backoff;
mod bandwidth;
mod environment;
mod handshake;
mod identity;
mod lease;
mod probe;
pub(super) mod report_queue;
mod reporting;
pub(super) mod reusable;
mod stun;
mod traffic;

use anyhow::{Context, Result, bail, ensure};
use quinn::{Endpoint, EndpointConfig, TokioRuntime};
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional},
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::{
    CONTROL, Request, Response,
    p2p::{NEGOTIATION_BUDGET, PATH_SELECTION_TIMEOUT, lease::Audience},
};
use tunnel_transport::{self as wire, QuicStream, Socket};
use uuid::Uuid;

const STREAM_REQUEST: u8 = 1;
const STREAM_READY: u8 = 2;
const STREAM_ACTIVATE: u8 = 3;
pub(super) use backoff::Backoff;
pub(crate) use environment::{
    assisted_address as configured_assisted_address, prewarm_enabled,
    stun_servers as configured_stun_servers, validate as validate_environment,
    validate_aliases as validate_environment_aliases,
};
type StreamAcknowledged = std::pin::Pin<
    Box<dyn Future<Output = Result<Option<quinn::VarInt>, quinn::StoppedError>> + Send>,
>;

pub(super) struct Direct {
    access_id: Uuid,
    endpoint: Endpoint,
    control: Socket,
    stream: QuicStream,
    stopped: StreamAcknowledged,
    lease: lease::LeaseState,
    provider: bool,
    report: bool,
    replay: bool,
    select_path: bool,
    bandwidth: Option<tunnel_protocol::p2p::BandwidthPolicy>,
    pub(super) connection: Option<(quinn::Connection, &'static str)>,
}

pub(super) async fn visit(
    gateway_endpoint: &str,
    (identity, root): (&ActiveIdentity, &str),
    path: &str,
    grant: Uuid,
    attempt: Option<&str>,
    budget: Duration,
) -> Result<Direct> {
    negotiate_visit(
        gateway_endpoint,
        (identity, root),
        path,
        grant,
        (attempt, budget),
        false,
        None,
    )
    .await
}

pub(super) async fn prewarm(
    gateway_endpoint: &str,
    (identity, root): (&ActiveIdentity, &str),
    path: &str,
    grant: Uuid,
    budget: Duration,
    primary_source: Option<&str>,
) -> Result<Direct> {
    negotiate_visit(
        gateway_endpoint,
        (identity, root),
        path,
        grant,
        (None, budget),
        true,
        primary_source,
    )
    .await
}

async fn negotiate_visit(
    gateway_endpoint: &str,
    (identity, root): (&ActiveIdentity, &str),
    path: &str,
    grant: Uuid,
    (attempt, budget): (Option<&str>, Duration),
    prewarm: bool,
    primary_source: Option<&str>,
) -> Result<Direct> {
    timeout(budget, async {
        let (mut control, report) = if prewarm {
            wire::connect_p2p_prewarm(gateway_endpoint, path, &identity.tls).await?
        } else {
            wire::connect_p2p_visit(gateway_endpoint, path, &identity.tls, attempt).await?
        };
        let request = Request::P2pVisitManaged {
            grant,
            trust: Vec::new(),
        };
        wire::send(&mut control, &request).await?;
        let exchange =
            probe::exchange(&mut control, root, identity, Some(path), Audience::Visitor).await?;
        ensure!(
            !prewarm || exchange.reuse,
            "对端未确认无业务拨号的 XTCP 预热"
        );
        let mut endpoint = endpoint(exchange.udp, None)?;
        endpoint.set_default_client_config(exchange.identity.client(exchange.trust)?);
        let connection = handshake::connect(
            &endpoint,
            &exchange.peer,
            exchange.pin.as_deref(),
            primary_source,
        )
        .await?;
        let source = exchange.peer.observed_by(connection.remote_address());
        tracing::debug!(
            candidate = %source,
            managed = exchange.pin.is_some(),
            "XTCP 已选中候选地址"
        );
        let (mut tx, mut rx) = connection.open_bi().await?;
        tx.write_all(&[STREAM_REQUEST]).await?;
        ensure!(
            rx.read_u8().await? == STREAM_READY,
            "直连提供端未确认目标就绪"
        );
        let mut direct = commit(
            endpoint,
            control,
            tx,
            rx,
            (exchange.id, false, report, exchange.lease),
        )
        .await?;
        direct.connection = exchange.reuse.then_some((connection, source));
        Ok(direct)
    })
    .await
    .context("XTCP 访问协商超时")?
}

pub(super) async fn provide(
    config: &Config,
    identity: &ActiveIdentity,
    id: Uuid,
    target: SocketAddr,
) -> Result<()> {
    let (direct, tcp) = timeout(NEGOTIATION_BUDGET, async {
        let mut control = wire::connect(&config.endpoint, CONTROL, &identity.tls).await?;
        wire::send(
            &mut control,
            &Request::P2pProvider {
                access_id: id,
                trust: Vec::new(),
            },
        )
        .await?;
        let exchange =
            probe::exchange(&mut control, &identity.trust, identity, None, Audience::Provider)
                .await?;
        ensure!(exchange.id == id, "直连访问标识不匹配");
        let raw = exchange.udp.into_std()?;
        let endpoint = Endpoint::new(
            EndpointConfig::default(),
            Some(exchange.identity.server(exchange.trust, exchange.reuse)?),
            raw.try_clone()?,
            Arc::new(TokioRuntime),
        )?;
        let punch = UdpSocket::from_std(raw)?;
        let (connection, mut tx, rx) = tokio::select! {
            result = handshake::accept(&endpoint, &exchange.peer, exchange.pin.as_deref()) => result?,
            () = probe::punch(&punch, &exchange.peer) => bail!("直连预热已结束"),
        };
        drop(punch);
        endpoint.set_server_config(None);
        let tcp = if exchange.reuse {
            None
        } else {
            let tcp = TcpStream::connect(target).await.context("直连目标拨号失败")?;
            wire::tune_tcp(&tcp);
            Some(tcp)
        };
        tx.write_all(&[STREAM_READY]).await?;
        let mut direct = commit(endpoint, control, tx, rx, (id, true, false, exchange.lease)).await?;
        direct.bandwidth = exchange.bandwidth;
        let source = exchange.peer.observed_by(connection.remote_address());
        direct.connection = exchange.reuse.then_some((connection, source));
        Ok::<_, anyhow::Error>((direct, tcp))
    })
    .await
    .context("XTCP 提供端协商超时")??;
    let mut direct = direct;
    let provider_report = if direct.replay {
        direct.replay = false;
        report_queue::grant(&mut direct.control)
            .await?
            .map(|until| reporting::Context::provider(config, direct.access_id, until))
    } else {
        None
    };
    match tcp {
        Some(tcp) => direct.bridge_with_report(tcp, None, provider_report).await,
        None => reusable::provide(direct, target, provider_report).await,
    }
}

fn endpoint(socket: UdpSocket, server: Option<quinn::ServerConfig>) -> Result<Endpoint> {
    Ok(Endpoint::new(
        EndpointConfig::default(),
        server,
        socket.into_std()?,
        Arc::new(TokioRuntime),
    )?)
}

async fn commit(
    endpoint: Endpoint,
    mut control: Socket,
    tx: quinn::SendStream,
    rx: quinn::RecvStream,
    (access_id, provider, report, verifier): (Uuid, bool, bool, lease::Verifier),
) -> Result<Direct> {
    wire::send(&mut control, &Request::P2pReady).await?;
    let (expires, select_path, replay, report) = match wire::receive(&mut control).await? {
        Response::P2pCommitted { expires_at } => (expires_at, false, false, report),
        Response::P2pProviderAudit { expires_at } if provider => (expires_at, false, false, true),
        Response::P2pProviderAuditWithReport { expires_at } if provider => {
            (expires_at, false, true, true)
        }
        Response::P2pSelectDirect { expires_at } if !provider => (expires_at, true, false, report),
        Response::P2pSelectDirectWithReport { expires_at } if !provider && report => {
            (expires_at, true, true, true)
        }
        _ => bail!("服务端未提交直连路径"),
    };
    let lease = lease::LeaseState::initial(&mut control, expires, verifier).await?;
    Ok(Direct {
        access_id,
        endpoint,
        control,
        stopped: Box::pin(tx.stopped()),
        stream: QuicStream::new(tx, rx),
        lease,
        provider,
        report,
        replay,
        select_path,
        bandwidth: None,
        connection: None,
    })
}

impl Direct {
    pub(super) async fn bridge(self, tcp: TcpStream, config: Option<&Config>) -> Result<()> {
        self.bridge_io(tcp, config).await
    }

    /// 将任意双工业务流接入已经提交的 QUIC 直连。
    ///
    /// Endpoint 的 TLS 卸载流不是 `TcpStream`，因此直连桥接必须复用
    /// `AsyncRead + AsyncWrite`，同时保持原生客户端 TCP 调用路径不变。
    pub(super) async fn bridge_io<I>(self, io: I, config: Option<&Config>) -> Result<()>
    where
        I: AsyncRead + AsyncWrite + Unpin + Send,
    {
        self.bridge_with_report(io, config, None).await
    }

    async fn bridge_with_report<I>(
        self,
        mut tcp: I,
        config: Option<&Config>,
        mut local_report: Option<reporting::Context<'_>>,
    ) -> Result<()>
    where
        I: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let Direct {
            access_id,
            endpoint,
            mut control,
            mut stream,
            stopped,
            mut lease,
            provider,
            report,
            replay,
            select_path,
            bandwidth,
            connection: _,
        } = self;
        let guard = lease.guard();
        let counters = traffic::Counts::default();
        let sending = (report && !provider).then_some(&counters);
        let link = provider.then(bandwidth::LinkRate::default);
        let result = async {
            if select_path {
                // 此时当前连接已经选择直连，确认过程超时也不会开启中继。
                timeout(
                    PATH_SELECTION_TIMEOUT,
                    wire::send(&mut control, &Request::P2pDirectSelected),
                )
                .await
                .context("向网关确认直连超时")??;
            }
            if replay {
                let until = report_queue::grant(&mut control).await?;
                local_report = config.zip(until).map(|(config, until)| {
                    reporting::Context::visitor(
                        config,
                        access_id,
                        until,
                        control.p2p_traffic_checkpoint(),
                    )
                });
            }
            let signal = traffic::signal(&mut control, &mut lease, sending, link.as_ref());
            tokio::pin!(signal);
            tokio::select! {
                biased;
                result = &mut signal => result,
                () = reporting::checkpoint(local_report.as_ref(), &counters) => unreachable!(),
                result = async {
                    let mut tcp = guard.wrap(&mut tcp);
                    let mut stream = guard.wrap(&mut stream);
                    timeout(NEGOTIATION_BUDGET, async {
                        // 访问端收到服务器提交后才允许提供端转发目标的业务字节。
                        if provider {
                            ensure!(stream.read_u8().await? == STREAM_ACTIVATE, "XTCP 直连未激活");
                        } else {
                            stream.write_u8(STREAM_ACTIVATE).await?;
                        }
                        Ok::<_, anyhow::Error>(())
                    }).await??;
                    tracing::info!(%access_id, "XTCP 已使用 QUIC 直连");
                    if provider && report {
                        bandwidth::bridge(
                            &mut traffic::Meter::new(&mut tcp, &counters.up),
                            &mut traffic::Meter::new(&mut stream, &counters.down),
                            bandwidth,
                            link.as_ref(),
                        ).await?;
                    } else if report {
                        copy_bidirectional(
                            &mut traffic::Meter::new(&mut tcp, &counters.down),
                            &mut traffic::Meter::new(&mut stream, &counters.up),
                        ).await?;
                    } else {
                        bandwidth::bridge(&mut tcp, &mut stream, bandwidth, link.as_ref()).await?;
                    }
                    traffic::confirm_delivery(stopped).await
                } => result,
            }
        }
        .await;
        let counts = counters.snapshot();
        let queued = reporting::persist(local_report.as_ref(), counts, result.is_ok()).await;
        if result.is_ok() && report {
            match traffic::finish(&mut control, counts).await {
                Ok(()) => report_queue::acknowledge(queued).await,
                Err(error) => tracing::debug!(%error, "XTCP 末次流量未确认"),
            }
        }
        if result.is_ok() && provider {
            // 仅正常流结束时发送明确关闭帧，区分提供端掉线或被吊销。
            let _ = timeout(Duration::from_secs(1), control.close(None)).await;
        }
        endpoint.close(0_u8.into(), b"closed");
        result
    }
}

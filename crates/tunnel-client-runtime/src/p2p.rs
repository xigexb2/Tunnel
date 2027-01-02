//! XTCP 信令和 QUIC 直连。连接建立前的失败可由同一映射的中继接管

mod backoff;
mod bandwidth;
mod datagrams;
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
mod visit;
pub(super) use visit::{endpoint_visit, prewarm, visit};

use anyhow::{Context, Result, bail, ensure};
use quinn::{Endpoint, EndpointConfig, TokioRuntime};
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional},
    net::{TcpStream, UdpSocket},
    sync::oneshot,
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
    pub(super) datagram: bool,
    pub(super) activated: bool,
    bandwidth: Option<tunnel_protocol::p2p::BandwidthPolicy>,
    pub(super) connection: Option<(quinn::Connection, &'static str)>,
}

enum Provider {
    Tcp(TcpStream),
    Udp(datagrams::Stream),
    Reuse,
}

/// 在确认业务就绪前连接授权目标。每个 UDP 访问者使用独立的单流会话。
pub(super) async fn provide(
    config: &Config,
    identity: &ActiveIdentity,
    id: Uuid,
    target: SocketAddr,
    datagram: bool,
) -> Result<()> {
    let (mut direct, provider) = timeout(NEGOTIATION_BUDGET, async {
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
        ensure!(!datagram || !exchange.reuse, "UDP 直连禁止预热或复用");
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
        let provider = if datagram {
            Provider::Udp(datagrams::Stream::connect(target).await?)
        } else if exchange.reuse {
            Provider::Reuse
        } else {
            let tcp = TcpStream::connect(target).await.context("直连目标拨号失败")?;
            wire::tune_tcp(&tcp);
            Provider::Tcp(tcp)
        };
        tx.write_all(&[STREAM_READY]).await?;
        let mut direct = commit(endpoint, control, tx, rx, (id, true, false, exchange.lease)).await?;
        direct.bandwidth = exchange.bandwidth;
        direct.datagram = datagram;
        let source = exchange.peer.observed_by(connection.remote_address());
        direct.connection = exchange.reuse.then_some((connection, source));
        Ok::<_, anyhow::Error>((direct, provider))
    })
    .await
    .context("提供端直连协商超时")??;
    let provider_report = if direct.replay {
        direct.replay = false;
        report_queue::grant(&mut direct.control)
            .await?
            .map(|until| reporting::Context::provider(config, direct.access_id, until))
    } else {
        None
    };
    match provider {
        Provider::Tcp(tcp) => {
            direct
                .bridge_with_report(tcp, None, provider_report, None)
                .await
        }
        Provider::Udp(udp) => {
            direct
                .bridge_with_report(udp, None, provider_report, None)
                .await
        }
        Provider::Reuse => reusable::provide(direct, target, provider_report).await,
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
        datagram: false,
        activated: false,
        bandwidth: None,
        connection: None,
    })
}

impl Direct {
    pub(super) async fn bridge(self, tcp: TcpStream, config: Option<&Config>) -> Result<()> {
        self.bridge_with_report(tcp, config, None, None).await
    }

    /// HTTP 响应完成时上层会释放驱动。此时立即停止业务复制，仍允许控制连接限时结算。
    pub(super) async fn bridge_ingress<I>(self, io: I) -> Result<()>
    where
        I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (scope, cancelled) = oneshot::channel();
        let result = tokio::spawn(async move {
            self.bridge_with_report(io, None, None, Some(cancelled))
                .await
        })
        .await;
        drop(scope);
        result.context("端点直连任务异常终止")?
    }

    async fn bridge_with_report<I>(
        self,
        mut tcp: I,
        config: Option<&Config>,
        mut local_report: Option<reporting::Context<'_>>,
        mut ingress: Option<oneshot::Receiver<()>>,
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
            datagram,
            activated,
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
                () = async {
                    if let Some(cancelled) = &mut ingress {
                        let _ = cancelled.await;
                    } else {
                        std::future::pending().await
                    }
                } => Ok(()),
                result = &mut signal => result,
                () = reporting::checkpoint(local_report.as_ref(), &counters) => unreachable!(),
                result = async {
                    let mut tcp = guard.wrap(&mut tcp);
                    let mut stream = guard.wrap(&mut stream);
                    timeout(NEGOTIATION_BUDGET, async {
                        // 访问端收到服务器提交后才允许提供端转发目标的业务字节。
                        if provider {
                            ensure!(stream.read_u8().await? == STREAM_ACTIVATE, "XTCP 直连未激活");
                        } else if !activated {
                            stream.write_u8(STREAM_ACTIVATE).await?;
                        }
                        Ok::<_, anyhow::Error>(())
                    }).await??;
                    tracing::info!(%access_id, protocol = if datagram { "udp" } else { "tcp" }, "已使用 QUIC 直连");
                    if provider && report {
                        bandwidth::bridge(
                            &mut traffic::Meter::direct(&mut tcp, &counters.up, datagram),
                            &mut traffic::Meter::direct(&mut stream, &counters.down, datagram),
                            bandwidth,
                            link.as_ref(),
                        ).await?;
                    } else if report {
                        copy_bidirectional(
                            &mut traffic::Meter::direct(&mut tcp, &counters.down, datagram),
                            &mut traffic::Meter::direct(&mut stream, &counters.up, datagram),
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
        if ingress.is_some() {
            drop(tcp);
        }
        let queued = reporting::persist(local_report.as_ref(), counts, result.is_ok()).await;
        if report && (result.is_ok() || (ingress.is_some() && counts != (0, 0))) {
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

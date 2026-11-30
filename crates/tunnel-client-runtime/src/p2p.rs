//! XTCP 信令和 QUIC 直连。连接建立前的失败可由同一映射的中继接管

mod backoff;
mod bandwidth;
mod handshake;
mod identity;
mod probe;
pub(super) mod report_queue;
pub(super) mod reusable;
mod stun;
mod traffic;

use anyhow::{Context, Result, bail, ensure};
use identity::Identity;
use quinn::{Endpoint, EndpointConfig, TokioRuntime};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpStream, UdpSocket},
    time::{Instant, timeout},
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_pki as pki;
use tunnel_protocol::{
    CONTROL, Request, Response,
    p2p::{LEASE_SECONDS, NEGOTIATION_BUDGET, PATH_SELECTION_TIMEOUT},
};
use tunnel_transport::{self as wire, QuicStream, Socket};
use uuid::Uuid;

const STREAM_REQUEST: u8 = 1;
const STREAM_READY: u8 = 2;
const STREAM_ACTIVATE: u8 = 3;
pub(super) use backoff::Backoff;
type StreamAcknowledged = std::pin::Pin<
    Box<dyn Future<Output = Result<Option<quinn::VarInt>, quinn::StoppedError>> + Send>,
>;

pub(super) struct Direct {
    access_id: Uuid,
    endpoint: Endpoint,
    control: Socket,
    stream: QuicStream,
    stopped: StreamAcknowledged,
    expires: i64,
    provider: bool,
    report: bool,
    replay: bool,
    select_path: bool,
    bandwidth: Option<tunnel_protocol::p2p::BandwidthPolicy>,
    pub(super) connection: Option<quinn::Connection>,
}

pub(super) enum VisitAuth<'a> {
    Secret(&'a str),
    Managed(Uuid),
}

pub(super) async fn visit(
    gateway_endpoint: &str,
    identity: &ActiveIdentity,
    path: &str,
    authorization: VisitAuth<'_>,
    attempt: Option<&str>,
    budget: Duration,
) -> Result<Direct> {
    timeout(budget, async {
        let local = Identity::generate(false)?;
        let (mut control, report) =
            wire::connect_p2p_visit(gateway_endpoint, path, &identity.tls, attempt).await?;
        let request = match authorization {
            VisitAuth::Secret(secret) => Request::P2pVisit {
                secret: secret.into(),
                trust: local.trust.clone(),
            },
            VisitAuth::Managed(grant) => Request::P2pVisitManaged {
                grant,
                trust: local.trust.clone(),
            },
        };
        wire::send(&mut control, &request).await?;
        let exchange = probe::exchange(&mut control, local).await?;
        let mut endpoint = endpoint(exchange.udp, None)?;
        endpoint.set_default_client_config(exchange.identity.client(exchange.trust)?);
        let connection =
            handshake::connect(&endpoint, &exchange.peer, exchange.pin.as_deref()).await?;
        tracing::debug!(
            candidate = %exchange.peer.observed_by(connection.remote_address()),
            managed = exchange.pin.is_some(),
            "XTCP 已选中候选地址"
        );
        let (mut tx, mut rx) = connection.open_bi().await?;
        tx.write_all(&[STREAM_REQUEST]).await?;
        ensure!(
            rx.read_u8().await? == STREAM_READY,
            "直连提供端未确认目标就绪"
        );
        let mut direct = commit(endpoint, control, tx, rx, exchange.id, false, report).await?;
        direct.connection = exchange.reuse.then_some(connection);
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
        let local = Identity::generate(true)?;
        let mut control = wire::connect(&config.endpoint, CONTROL, &identity.tls).await?;
        wire::send(
            &mut control,
            &Request::P2pProvider {
                access_id: id,
                trust: local.trust.clone(),
            },
        )
        .await?;
        let exchange = probe::exchange(&mut control, local).await?;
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
        let mut direct = commit(endpoint, control, tx, rx, id, true, false).await?;
        direct.bandwidth = exchange.bandwidth;
        direct.connection = exchange.reuse.then_some(connection);
        Ok::<_, anyhow::Error>((direct, tcp))
    })
    .await
    .context("XTCP 提供端协商超时")??;
    match tcp {
        Some(tcp) => direct.bridge(tcp, None).await,
        None => reusable::provide(direct, target).await,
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
    access_id: Uuid,
    provider: bool,
    report: bool,
) -> Result<Direct> {
    wire::send(&mut control, &Request::P2pReady).await?;
    let (expires, select_path, replay, report) = match wire::receive(&mut control).await? {
        Response::P2pCommitted { expires_at } => (expires_at, false, false, report),
        Response::P2pProviderAudit { expires_at } if provider => (expires_at, false, false, true),
        Response::P2pSelectDirect { expires_at } if !provider => (expires_at, true, false, report),
        Response::P2pSelectDirectWithReport { expires_at } if !provider && report => {
            (expires_at, true, true, true)
        }
        _ => bail!("服务端未提交直连路径"),
    };
    let _ = deadline(expires)?;
    Ok(Direct {
        access_id,
        endpoint,
        control,
        stopped: Box::pin(tx.stopped()),
        stream: QuicStream::new(tx, rx),
        expires,
        provider,
        report,
        replay,
        select_path,
        bandwidth: None,
        connection: None,
    })
}

impl Direct {
    pub(super) async fn bridge(self, mut tcp: TcpStream, config: Option<&Config>) -> Result<()> {
        let Direct {
            access_id,
            endpoint,
            mut control,
            mut stream,
            stopped,
            expires,
            provider,
            report,
            replay,
            select_path,
            bandwidth,
            connection: _,
        } = self;
        let counters = traffic::Counts::default();
        let sending = (report && !provider).then_some(&counters);
        let mut replay_until = None;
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
                replay_until = report_queue::grant(&mut control).await?;
            }
            let signal = traffic::signal(&mut control, expires, sending);
            tokio::pin!(signal);
            tokio::select! {
                biased;
                result = &mut signal => result,
                result = async {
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
                        ).await?;
                    } else if report {
                        copy_bidirectional(
                            &mut traffic::Meter::new(&mut tcp, &counters.down),
                            &mut traffic::Meter::new(&mut stream, &counters.up),
                        ).await?;
                    } else {
                        bandwidth::bridge(&mut tcp, &mut stream, bandwidth).await?;
                    }
                    // 等待对端确认本方向的 FIN，避免关闭端点时丢弃尚在途的数据。
                    let _ = timeout(Duration::from_secs(2), stopped).await?;
                    Ok(())
                } => result,
            }
        }
        .await;
        if result.is_ok() && report {
            let counts = counters.snapshot();
            let queued = match config.zip(replay_until) {
                Some((config, until)) => {
                    report_queue::persist(config, access_id, until, counts).await
                }
                None => None,
            };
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

fn deadline(expires: i64) -> Result<Instant> {
    let seconds = expires.saturating_sub(pki::now());
    ensure!(
        (1..=LEASE_SECONDS).contains(&seconds),
        "XTCP 授权期限超出允许范围"
    );
    Ok(Instant::now() + Duration::from_secs(seconds as u64))
}

//! XTCP 信令和 QUIC 直连。连接建立前的失败可由同一映射的中继接管

mod identity;
mod probe;
mod traffic;

use anyhow::{Context, Result, bail, ensure};
use identity::{Identity, SERVER_NAME};
use quinn::{Endpoint, EndpointConfig, TokioRuntime};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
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
const RETRY_COOLDOWN: Duration = Duration::from_secs(15);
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
    select_path: bool,
}

/// 单个访问监听的重试预算，短期失败期间新连接优先使用中继。
#[derive(Default)]
pub(super) struct Backoff(Mutex<Option<Instant>>);

impl Backoff {
    pub(super) fn try_direct(&self) -> bool {
        let mut next = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(eligible) = *next {
            let now = Instant::now();
            if eligible > now {
                return false;
            }
            *next = Some(now + RETRY_COOLDOWN);
        }
        true
    }

    pub(super) fn record(&self, failed: bool) {
        let mut next = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *next = failed.then(|| Instant::now() + RETRY_COOLDOWN);
    }
}

pub(super) async fn visit(
    config: &Config,
    identity: &ActiveIdentity,
    path: &str,
    secret: &str,
    attempt: Option<&str>,
    budget: Duration,
) -> Result<Direct> {
    timeout(budget, async {
        let local = Identity::generate(false)?;
        let (mut control, report) =
            wire::connect_p2p_visit(&config.endpoint, path, &identity.tls, attempt).await?;
        wire::send(
            &mut control,
            &Request::P2pVisit {
                secret: secret.to_owned(),
                trust: local.trust.clone(),
            },
        )
        .await?;
        let (udp, id, peer, trust) = probe::exchange(&mut control).await?;
        let mut endpoint = endpoint(udp, None)?;
        endpoint.set_default_client_config(local.client(trust)?);
        let connection = endpoint.connect(peer, SERVER_NAME)?.await?;
        let (mut tx, mut rx) = connection.open_bi().await?;
        tx.write_all(&[STREAM_REQUEST]).await?;
        ensure!(
            rx.read_u8().await? == STREAM_READY,
            "直连提供端未确认目标就绪"
        );
        commit(endpoint, control, tx, rx, id, false, report).await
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
        let (udp, received_id, peer, trust) = probe::exchange(&mut control).await?;
        ensure!(received_id == id, "直连访问标识不匹配");
        let raw = udp.into_std()?;
        let endpoint = Endpoint::new(
            EndpointConfig::default(),
            Some(local.server(trust)?),
            raw.try_clone()?,
            Arc::new(TokioRuntime),
        )?;
        let punch = UdpSocket::from_std(raw)?;
        let connection = tokio::select! {
            result = accept_peer(&endpoint, peer) => result?,
            result = probe::punch(&punch, peer) => {
                result?;
                bail!("直连预热已结束");
            }
        };
        drop(punch);
        endpoint.set_server_config(None);
        let (mut tx, mut rx) = connection.accept_bi().await?;
        ensure!(rx.read_u8().await? == STREAM_REQUEST, "直连数据流格式无效");
        let tcp = TcpStream::connect(target)
            .await
            .context("直连目标拨号失败")?;
        wire::tune_tcp(&tcp);
        tx.write_all(&[STREAM_READY]).await?;
        let direct = commit(endpoint, control, tx, rx, id, true, false).await?;
        Ok::<_, anyhow::Error>((direct, tcp))
    })
    .await
    .context("XTCP 提供端协商超时")??;
    direct.bridge(tcp).await
}

fn endpoint(socket: UdpSocket, server: Option<quinn::ServerConfig>) -> Result<Endpoint> {
    Ok(Endpoint::new(
        EndpointConfig::default(),
        server,
        socket.into_std()?,
        Arc::new(TokioRuntime),
    )?)
}

async fn accept_peer(endpoint: &Endpoint, peer: SocketAddr) -> Result<quinn::Connection> {
    loop {
        let incoming = endpoint.accept().await.context("直连套接字已关闭")?;
        if incoming.remote_address() != peer {
            // 静默忽略未经探测的来源，避免向其发送 QUIC 错误帧。
            incoming.ignore();
            continue;
        }
        return Ok(incoming.await?);
    }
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
    let (expires, select_path) = match wire::receive(&mut control).await? {
        Response::P2pCommitted { expires_at } => (expires_at, false),
        Response::P2pSelectDirect { expires_at } if !provider => (expires_at, true),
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
        select_path,
    })
}

impl Direct {
    pub(super) async fn bridge(self, mut tcp: TcpStream) -> Result<()> {
        let Direct {
            access_id,
            endpoint,
            mut control,
            mut stream,
            stopped,
            expires,
            provider,
            report,
            select_path,
        } = self;
        let counters = traffic::Counts::default();
        let sending = report.then_some(&counters);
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
                    if report {
                        copy_bidirectional(
                            &mut traffic::Meter::new(&mut tcp, &counters.down),
                            &mut traffic::Meter::new(&mut stream, &counters.up),
                        ).await?;
                    } else {
                        copy_bidirectional(&mut tcp, &mut stream).await?;
                    }
                    // 等待对端确认本方向的 FIN，避免关闭端点时丢弃尚在途的数据。
                    let _ = timeout(Duration::from_secs(2), stopped).await?;
                    Ok(())
                } => result,
            }
        }
        .await;
        if result.is_ok()
            && report
            && let Err(error) = traffic::finish(&mut control, &counters).await
        {
            tracing::debug!(%error, "XTCP 末次流量未确认");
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

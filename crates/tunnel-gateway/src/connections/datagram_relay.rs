//! 独立的 QUIC 和 KCP 监听仅允许提供端绑定一次性工作票据。

use crate::{
    ServerHooks, Tls, WorkOrigin, WorkTransport, device_stream, global_security_allows,
    work::RelayStream,
};
use anyhow::{Context, Result, ensure};
use quinn::{Connection, Endpoint};
use rustls::pki_types::CertificateDer;
use std::{future::pending, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    sync::{Semaphore, mpsc, watch},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_kcp::KcpListener;
use tokio_rustls::TlsAcceptor;
use tunnel_pki as pki;
use tunnel_session::State;
use tunnel_storage as store;
use tunnel_storage::SecurityProtocol;
use tunnel_transport::{self as wire, KcpIo, QuicStream, RelayTransportTuning, TransportTokenGate};

mod binding;

use binding::bind_stream;

const MAX_QUIC_CONNECTIONS: usize = 512;
const MAX_RELAY_STREAMS: usize = 1024;

/// 提供端工作中继的可选 QUIC 和 KCP 监听器
pub struct RelayListeners {
    quic: Option<Endpoint>,
    kcp: Option<KcpIngress>,
    config: QuicTuning,
}

enum KcpIngress {
    Direct(KcpListener, u16),
    Shared(mpsc::Receiver<(tokio::io::DuplexStream, SocketAddr)>, u16),
}

impl KcpIngress {
    /// 两种套接字归属均把原始 KCP 对端地址交给同一个原生证书认证流程。
    async fn accept(&mut self) -> Result<(Box<dyn wire::Io>, SocketAddr)> {
        match self {
            Self::Direct(listener, _) => {
                let (stream, source) = listener.accept().await?;
                Ok((Box::new(KcpIo::new(stream)), source))
            }
            Self::Shared(receiver, _) => {
                let (stream, source) = receiver.recv().await.context("共享 KCP 分发器已结束")?;
                Ok((Box::new(stream), source))
            }
        }
    }

    /// 返回 KCP 实际监听端口，供全局安全组端口规则匹配。
    fn local_port(&self) -> u16 {
        match self {
            Self::Direct(_, port) | Self::Shared(_, port) => *port,
        }
    }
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
    /// 使用默认传输参数绑定启用的入口，端口缺省时不绑定
    pub async fn bind(
        quic: Option<SocketAddr>,
        kcp: Option<SocketAddr>,
        tls: &Tls,
    ) -> Result<Self> {
        Self::bind_with_tuning(quic, kcp, tls, RelayTransportTuning::default(), 256).await
    }

    /// 校验传输参数并绑定入口，任一端口绑定失败时释放已创建的监听器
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
            Some(KcpIngress::Direct(listener, address.port()))
        } else {
            None
        };
        Ok(Self {
            quic,
            kcp,
            config: options,
        })
    }

    /// 接收共享 UDP 监听器已还原的原生 KCP 字节流，保留现有认证及工作票据检查。
    pub fn attach_shared_kcp(
        &mut self,
        receiver: mpsc::Receiver<(tokio::io::DuplexStream, SocketAddr)>,
        local_port: u16,
    ) -> Result<()> {
        ensure!(self.kcp.is_none(), "原生 KCP 已绑定独立监听器");
        ensure!(local_port != 0, "共享 KCP 监听端口无效");
        self.kcp = Some(KcpIngress::Shared(receiver, local_port));
        Ok(())
    }

    /// 使用默认准入钩子运行已绑定的入口
    pub async fn run(
        self,
        state: Arc<State>,
        tls: watch::Receiver<Tls>,
        token: TransportTokenGate,
    ) -> Result<()> {
        self.run_with_hooks(state, tls, token, ServerHooks::default())
            .await
    }

    /// 并行运行入口，QUIC 和 KCP 共用工作流名额
    ///
    /// 任一监听失败会结束其他监听，并取消等待握手或绑定的子任务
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
            // 持续接入时优先回收结束的任务，限制完成队列占用。
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::error!(%error, "QUIC 中继任务异常退出");
            },
            incoming = endpoint.accept() => {
                let incoming = incoming.context("QUIC 中继入口已关闭")?;
                // 验证回程地址后再分配握手和连接资源。
                if incoming.may_retry() {
                    if let Err(error) = incoming.retry() {
                        tracing::debug!(%error, "QUIC 中继重试失败");
                    }
                    continue;
                }
                let source = incoming.remote_address();
                let local_port = endpoint.local_addr()?.port();
                if !global_security_allows(&state, source.ip(), SecurityProtocol::Udp, local_port).await? {
                    tracing::debug!(source = %source, local_port, "全局安全组拒绝 QUIC 中继入口连接");
                    incoming.refuse();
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
    let device_use = device_stream::certificate_use(&state, &fingerprint, false).await?;
    let (_, device_expires) = store::authorize(&state.db, &fingerprint).await?;
    let expires = expires.min(device_expires);
    let remaining = u64::try_from(expires.saturating_sub(pki::now())).unwrap_or(0);
    let deadline = sleep(Duration::from_secs(remaining));
    tokio::pin!(deadline);
    let fingerprint = Arc::<str>::from(fingerprint);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut deadline => {
                connection.close(0_u8.into(), "工作中继证书已过期".as_bytes());
                return Ok(());
            }
            _ = device_use.cancelled() => {
                connection.close(0_u8.into(), "设备已吊销".as_bytes());
                return Ok(());
            }
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::error!(%error, "QUIC 工作流任务异常退出");
            },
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
        }
    }
}

async fn run_kcp(
    listener: Option<KcpIngress>,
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
                let local_port = listener.local_port();
                if !global_security_allows(&state, source.ip(), SecurityProtocol::Udp, local_port).await? {
                    tracing::debug!(source = %source, local_port, "全局安全组拒绝 KCP 中继入口连接");
                    continue;
                }
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                let config = tls.borrow().clone();
                let state = state.clone();
                let token = token.clone();
                let hooks = hooks.clone();
                tasks.spawn(async move {
                    let result = async {
                        ensure!(config.expires_at > pki::now(), "服务端证书已过期");
                        let tls = timeout(state.relay_handshake_timeout, TlsAcceptor::from(config.authenticated).accept(stream)).await??;
                        let peer = tls.get_ref().1.peer_certificates().and_then(|chain| chain.first())
                            .context("KCP 缺少提供端证书")?;
                        let fingerprint = pki::fingerprint(peer.as_ref());
                        let device_use = device_stream::certificate_use(&state, &fingerprint, false).await?;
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

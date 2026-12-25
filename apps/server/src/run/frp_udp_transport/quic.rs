//! 使用 FRP 的 ALPN 接受 QUIC 双向流并直接交付 FRP 消息层。
//!
//! 创建时间：2026-12-11T21:01:00+08:00
//! 版本：0.0.1
//! 作者：xigexb

use super::super::frp_transport::{AcceptedStream, Carrier, TlsPolicy};
use anyhow::{Context, Result};
use quinn::{Endpoint, Incoming, TransportConfig, crypto::rustls::QuicServerConfig};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{sync::mpsc, task::JoinSet, time::timeout};
use tunnel_gateway::global_security_allows;
use tunnel_session::State;
use tunnel_storage::SecurityProtocol;
use tunnel_transport::QuicStream;

/// FRP v0.72.0 使用的 QUIC 应用层协议标识。
const ALPN: &[u8] = b"frp";
/// 单个监听器中等待握手或已建立的 QUIC 连接上限。
const MAX_CONNECTIONS: usize = 256;
/// 单个 QUIC 连接允许对端同时打开的双向流数。
const MAX_STREAMS: u16 = 256;
/// 单个连接的累计未读数据预算。
const RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
/// FRP v0.72.0 默认 QUIC 探活间隔。
const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// FRP v0.72.0 默认 QUIC 空闲时间。
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// 已通过回程校验后等待握手完成的最长时间。
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// FRP QUIC 端点，每条物理连接独立拥有逻辑流。
pub(in super::super) struct FrpQuicListener(Endpoint, TlsPolicy);

impl FrpQuicListener {
    /// 使用 FRP TLS 证书绑定 UDP 端点。
    pub(in super::super) fn bind(address: SocketAddr, policy: &TlsPolicy) -> Result<Self> {
        let mut tls = policy.config.as_ref().clone();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let crypto = QuicServerConfig::try_from(tls).context("配置 FRP QUIC TLS")?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let mut transport = TransportConfig::default();
        transport
            .max_concurrent_bidi_streams(MAX_STREAMS.into())
            .max_concurrent_uni_streams(0_u8.into())
            .max_idle_timeout(Some(IDLE_TIMEOUT.try_into()?))
            .keep_alive_interval(Some(KEEP_ALIVE))
            .receive_window(RECEIVE_WINDOW.into())
            .datagram_receive_buffer_size(None);
        config.transport_config(Arc::new(transport));
        let endpoint = Endpoint::server(config, address)
            .with_context(|| format!("绑定 FRP QUIC 入口 {address}"))?;
        tracing::info!(address = %endpoint.local_addr()?, "FRP QUIC 兼容入口已启用");
        Ok(Self(endpoint, policy.clone()))
    }

    /// 接受 QUIC 连接。超出连接预算时立即拒绝新连接。
    pub(in super::super) async fn run(
        self,
        state: Arc<State>,
        streams: mpsc::Sender<AcceptedStream>,
    ) -> Result<()> {
        let mut tasks = JoinSet::new();
        let listen = self.0.local_addr()?;
        loop {
            tokio::select! {
                _ = streams.closed() => break,
                incoming = self.0.accept() => {
                    let Some(incoming) = incoming else { break };
                    if tasks.len() >= MAX_CONNECTIONS {
                        incoming.refuse();
                    } else if !incoming.remote_address_validated() {
                        // 先确认客户端能从声明的源地址收到响应，再启动握手任务。
                        let _ = incoming.retry();
                    } else {
                        let source = incoming.remote_address();
                        let local_port = listen.port();
                        if !global_security_allows(&state, source.ip(), SecurityProtocol::Udp, local_port).await? {
                            tracing::debug!(source = %source, local_port, "全局安全组拒绝 FRP QUIC 入口连接");
                            incoming.refuse();
                            continue;
                        }
                        tasks.spawn(serve_connection(incoming, listen, streams.clone(), self.1.clone()));
                    }
                }
                Some(result) = tasks.join_next() => match result {
                    Ok(Ok(())) => {},
                    Ok(Err(error)) => tracing::debug!(%error, "FRP QUIC 对端结束"),
                    Err(error) => tracing::warn!(%error, "FRP QUIC 对端任务异常退出"),
                },
            }
        }
        self.0.close(0_u8.into(), b"");
        Ok(())
    }
}

/// 交付 FRP QUIC 的每条双向流，并在物理连接结束时取消该连接上的业务。
async fn serve_connection(
    incoming: Incoming,
    listen: SocketAddr,
    streams: mpsc::Sender<AcceptedStream>,
    policy: TlsPolicy,
) -> Result<()> {
    let connection = timeout(HANDSHAKE_TIMEOUT, incoming)
        .await
        .context("FRP QUIC 握手超时")?
        .context("接受 FRP QUIC 握手")?;
    let local = SocketAddr::new(connection.local_ip().unwrap_or(listen.ip()), listen.port());
    let certificate = match connection.peer_identity() {
        Some(identity) => {
            let chain = identity
                .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                .map_err(|_| anyhow::anyhow!("FRP QUIC 客户端证书链类型无效"))?;
            policy.peer(chain.as_slice())
        }
        None => policy.peer(&[]),
    };
    let carrier = Carrier::new();
    let _guard = carrier.drop_guard();
    loop {
        let (send, recv) = tokio::select! {
            _ = carrier.cancelled() => break,
            _ = streams.closed() => break,
            result = connection.accept_bi() => match result {
                Ok(stream) => stream,
                Err(_) => break,
            },
        };
        let stream = AcceptedStream::new(
            Box::new(QuicStream::new(send, recv)),
            connection.remote_address(),
            local,
            Some(carrier.clone()),
            certificate.clone(),
        );
        tokio::select! {
            _ = carrier.cancelled() => break,
            _ = connection.closed() => break,
            result = streams.send(stream) => if result.is_err() { break },
        }
    }
    connection.close(0_u8.into(), b"");
    Ok(())
}

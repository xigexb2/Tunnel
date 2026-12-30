//! QUIC 工作中继的连接复用和传输设置。

use super::{
    ClientConnector, QuicStream, RelayClientTuning, RelayTransportTuning,
    carriers::{Carriers, Lease, Peer},
};
use anyhow::{Context, Result, ensure};
use futures_util::{FutureExt, StreamExt, stream::FuturesUnordered};
use quinn::{
    Connection, Endpoint, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use std::{sync::Arc, time::Duration};
use tokio::time::timeout;

const QUIC_ALPN: &[u8] = b"xigexb-relay/quic-msgpack/1";
const CONNECTION_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;

pub(super) struct QuicDialer {
    config: quinn::ClientConfig,
    peers: Carriers<QuicPeer>,
}

struct QuicPeer {
    _endpoint: Endpoint,
    connection: Connection,
}

impl Peer for QuicPeer {
    type Handle = Connection;

    fn available(&self) -> bool {
        self.connection.close_reason().is_none()
    }

    fn take(&mut self) -> Self::Handle {
        self.connection.clone()
    }
}

impl QuicDialer {
    /// 仅初始化独立连接槽，各槽共用当前证书代次的传输参数
    pub(super) fn new(
        tls: &ClientConnector,
        tuning: RelayClientTuning,
        pool_size: u8,
    ) -> Result<Self> {
        let mut crypto = (**tls.tls.config()).clone();
        crypto.alpn_protocols = vec![QUIC_ALPN.to_vec()];
        let crypto =
            QuicClientConfig::with_initial(Arc::new(crypto), tunnel_pki::quic_initial_suite())?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(quic_transport(tuning.transport, None));
        Ok(Self {
            config,
            peers: Carriers::new(pool_size, tuning),
        })
    }

    pub(super) async fn stream(
        &self,
        tls: &ClientConnector,
        hostname: &str,
        port: u16,
    ) -> Result<impl crate::Io + use<>> {
        let select = || self.peers.acquire(|| self.connect(tls, hostname, port));
        let (connection, lease) = select().await?;
        // 正常开流只需一次轮询，不创建候选队列和定时器。
        if let Some(Ok((send, recv))) = connection.open_bi().now_or_never() {
            return Ok(lease.track(QuicStream::new(send, recv)));
        }
        // 多个承载都可能用完额度。每个承载只排队一次，谁先取得额度就用谁，
        // 其他等待随本次请求释放。所有等待与扩容共用外层拨号期限。
        let mut ids = vec![connection.stable_id()];
        let mut waiting = FuturesUnordered::new();
        waiting.push(wait_stream(connection, lease));
        let mut retried = false;
        loop {
            let candidate = tokio::select! {
                biased;
                Some((id, lease, result)) = waiting.next() => match result {
                    Ok((send, recv)) => return Ok(lease.track(QuicStream::new(send, recv))),
                    Err(error) => {
                        self.peers.discard(&lease);
                        ids.retain(|&value| value != id);
                        if !waiting.is_empty() {
                            continue;
                        }
                        if retried {
                            return Err(error).context("重新打开 QUIC 工作流");
                        }
                        retried = true;
                        select().await?
                    }
                },
                selected = async {
                    self.peers.wait_to_reselect(ids.len()).await;
                    select().await
                } => selected?,
            };
            let id = candidate.0.stable_id();
            if !ids.contains(&id) {
                ids.push(id);
                waiting.push(wait_stream(candidate.0, candidate.1));
            }
        }
    }

    async fn connect(&self, tls: &ClientConnector, hostname: &str, port: u16) -> Result<QuicPeer> {
        let mut error = None;
        for address in tls.dialer.resolve(hostname, port).await? {
            let local = tls.dialer.bind_address(address);
            let result = async {
                let endpoint =
                    Endpoint::client(local).with_context(|| format!("绑定 QUIC 源地址 {local}"))?;
                let connecting = endpoint.connect_with(self.config.clone(), address, hostname)?;
                let connection = timeout(Duration::from_secs(3), connecting).await??;
                Ok::<_, anyhow::Error>(QuicPeer {
                    _endpoint: endpoint,
                    connection,
                })
            }
            .await;
            match result {
                Ok(peer) => return Ok(peer),
                Err(reason) => error = Some(reason),
            }
        }
        Err(error.unwrap_or_else(|| anyhow::anyhow!("中继地址解析为空")))
    }
}

/// 在流控额度不足期间保留阻塞计时。未获选的等待通过租约自动注销。
async fn wait_stream(
    connection: Connection,
    mut lease: Lease,
) -> (
    usize,
    Lease,
    Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError>,
) {
    lease.write(&std::task::Poll::Pending);
    let result = connection.open_bi().await;
    lease.write(&std::task::Poll::Ready(Ok(0)));
    (connection.stable_id(), lease, result)
}

pub fn quic_server_config(tls: &rustls::ServerConfig) -> Result<quinn::ServerConfig> {
    quic_server_config_with_tuning(tls, RelayTransportTuning::default(), 256)
}

pub fn quic_server_config_with_tuning(
    tls: &rustls::ServerConfig,
    tuning: RelayTransportTuning,
    max_streams: u16,
) -> Result<quinn::ServerConfig> {
    tuning.validate()?;
    ensure!(
        (1..=256).contains(&max_streams),
        "QUIC 工作流上限必须为 1 至 256"
    );
    let mut crypto = tls.clone();
    crypto.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    let crypto =
        QuicServerConfig::with_initial(Arc::new(crypto), tunnel_pki::quic_initial_suite())?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server.transport_config(quic_transport(tuning, Some(max_streams)));
    Ok(server)
}

fn quic_transport(tuning: RelayTransportTuning, server_limit: Option<u16>) -> Arc<TransportConfig> {
    let idle = Duration::from_secs(u64::from(tuning.quic_idle_timeout_secs));
    let mut config = TransportConfig::default();
    config.crypto_buffer_size(tunnel_pki::QUIC_CRYPTO_BUFFER_BYTES);
    config
        .max_concurrent_uni_streams(0_u8.into())
        .max_concurrent_bidi_streams(server_limit.unwrap_or(0).into())
        // 单流沿用库的窗口设置，连接级窗口约束所有流累计未读的数据。
        .receive_window(CONNECTION_RECEIVE_WINDOW.into())
        .max_idle_timeout(Some(idle.try_into().expect("有效超时")))
        .keep_alive_interval(tuning.quic_keepalive(server_limit.is_some()))
        .datagram_receive_buffer_size(None);
    Arc::new(config)
}

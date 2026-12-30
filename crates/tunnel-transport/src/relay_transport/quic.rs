//! QUIC 工作中继的连接复用和传输设置。

use super::{ClientConnector, QuicStream, RelayTransportTuning, carriers::Carriers};
use anyhow::{Context, Result, ensure};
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

impl QuicDialer {
    /// 仅初始化独立连接槽，各槽共用当前证书代次的传输参数
    pub(super) fn new(
        tls: &ClientConnector,
        tuning: RelayTransportTuning,
        pool_size: u8,
    ) -> Result<Self> {
        let mut crypto = (**tls.tls.config()).clone();
        crypto.alpn_protocols = vec![QUIC_ALPN.to_vec()];
        let crypto =
            QuicClientConfig::with_initial(Arc::new(crypto), tunnel_pki::quic_initial_suite())?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(quic_transport(tuning, None));
        Ok(Self {
            config,
            peers: Carriers::new(pool_size),
        })
    }

    pub(super) async fn stream(
        &self,
        tls: &ClientConnector,
        hostname: &str,
        port: u16,
    ) -> Result<QuicStream> {
        let connection = self.connection(tls, hostname, port).await?;
        let (send, recv) = match connection.open_bi().await {
            Ok(stream) => stream,
            Err(error) => {
                // 承载可能在检查存活后关闭。尚未提交票据时可在同一拨号预算内重连一次。
                tracing::debug!(%error, "打开 QUIC 工作流前承载已结束，重新拨号");
                self.connection(tls, hostname, port)
                    .await?
                    .open_bi()
                    .await
                    .context("打开重连后的 QUIC 工作流")?
            }
        };
        Ok(QuicStream::new(send, recv))
    }

    /// 在轮询选中的槽内复用有效连接，失效时串行重建该槽
    async fn connection(
        &self,
        tls: &ClientConnector,
        hostname: &str,
        port: u16,
    ) -> Result<Connection> {
        // 单条双向流始终使用同一连接，轮询仅在创建新流时发生。
        let slot = self
            .peers
            .candidates()
            .next()
            .context("QUIC 中继连接池为空")?;
        let mut current = slot.lock().await;
        if let Some(peer) = current
            .as_ref()
            .filter(|peer| peer.connection.close_reason().is_none())
        {
            return Ok(peer.connection.clone());
        }
        let peer = self.connect(tls, hostname, port).await?;
        let connection = peer.connection.clone();
        *current = Some(peer);
        Ok(connection)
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

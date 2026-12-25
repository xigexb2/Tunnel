//! 接收 QUIC 访问者连接，并交给与 TCP/TLS 相同的业务准入流程。

use super::{VISITOR_HANDSHAKE_TIMEOUT, accept_quic_visitor};
use crate::{P2pIngress, ServerHooks, Tls, global_security_allows};
use anyhow::{Context, Result, ensure};
use quinn::{
    Endpoint, EndpointConfig, TokioRuntime, TransportConfig, crypto::rustls::QuicServerConfig,
};
use rustls::pki_types::CertificateDer;
use std::{
    net::{SocketAddr, UdpSocket},
    sync::Arc,
};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
use tunnel_pki as pki;
use tunnel_protocol::visitor_auth;
use tunnel_session::State;
use tunnel_storage::SecurityProtocol;
use tunnel_transport::{QuicStream, TransportTokenGate};

const MAX_CONNECTIONS: usize = 512;

/// 接受已认证访问者的 QUIC 监听器，与工作中继的 ALPN 独立
pub struct QuicVisitor {
    endpoint: Endpoint,
}

impl QuicVisitor {
    /// 绑定 UDP 地址，按配置与 XTCP 的地址探测共享套接字
    pub fn bind(address: SocketAddr, tls: &Tls, shared_probe: Option<&P2pIngress>) -> Result<Self> {
        let config = server_config(tls)?;
        let endpoint = if let Some(probe) = shared_probe {
            let socket = UdpSocket::bind(address).context("绑定访问者与 XTCP 共用 UDP 端口")?;
            let runtime = Arc::new(TokioRuntime);
            let socket = probe.share_quic_socket(socket, runtime.as_ref())?;
            Endpoint::new_with_abstract_socket(
                EndpointConfig::default(),
                Some(config),
                socket,
                runtime,
            )?
        } else {
            Endpoint::server(config, address).context("绑定 QUIC 访问者入口")?
        };
        tracing::info!(address = %endpoint.local_addr()?, "QUIC 访问者入口已绑定");
        Ok(Self { endpoint })
    }

    /// 监听证书更新并有界接入，每条 QUIC 连接只允许一个业务流
    pub async fn run(
        self,
        state: Arc<State>,
        mut tls: watch::Receiver<Tls>,
        p2p: Arc<P2pIngress>,
        token: TransportTokenGate,
        hooks: ServerHooks,
    ) -> Result<()> {
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let local_port = self.endpoint.local_addr()?.port();
        let mut expires = tls.borrow().expires_at;
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                changed = tls.changed() => {
                    changed.context("访问者证书发布通道已结束")?;
                    let config = tls.borrow_and_update();
                    self.endpoint.set_server_config(Some(server_config(&config)?));
                    expires = config.expires_at;
                }
                Some(result) = tasks.join_next() => if let Err(error) = result {
                    tracing::error!(%error, "QUIC 访问者任务异常退出");
                },
                incoming = self.endpoint.accept() => {
                    let incoming = incoming.context("QUIC 访问者入口已关闭")?;
                    // 地址验证通过后再分配握手资源。
                    if incoming.may_retry() {
                        if let Err(error) = incoming.retry() {
                            tracing::debug!(%error, "QUIC 访问者地址验证失败");
                        }
                        continue;
                    }
                    let source = incoming.remote_address();
                    if !global_security_allows(&state, source.ip(), SecurityProtocol::Udp, local_port).await? {
                        tracing::debug!(source = %source, local_port, "全局安全组拒绝 QUIC 访问者入口连接");
                        incoming.refuse();
                        continue;
                    }
                    let Ok(permit) = slots.clone().try_acquire_owned() else {
                        incoming.refuse();
                        continue;
                    };
                    let state = state.clone();
                    let p2p = p2p.clone();
                    let token = token.clone();
                    let hooks = hooks.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let result = accept(incoming, state, expires, local_port, &p2p, (&token, &hooks)).await;
                        if let Err(error) = result {
                            tracing::debug!(%error, "QUIC 访问者连接已结束");
                        }
                    });
                }
            }
        }
    }
}

fn server_config(tls: &Tls) -> Result<quinn::ServerConfig> {
    let mut crypto = tls.authenticated.as_ref().clone();
    crypto.alpn_protocols = vec![visitor_auth::TLS_ALPN.to_vec()];
    let crypto = QuicServerConfig::with_initial(Arc::new(crypto), pki::quic_initial_suite())?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    // 来源地址参加映射安全组校验，会话需要绑定通过校验的来源。
    config.migration(false);
    let mut transport = TransportConfig::default();
    transport
        .crypto_buffer_size(pki::QUIC_CRYPTO_BUFFER_BYTES)
        .max_concurrent_bidi_streams(1_u8.into())
        .max_concurrent_uni_streams(0_u8.into())
        .datagram_receive_buffer_size(None);
    config.transport_config(Arc::new(transport));
    Ok(config)
}

async fn accept(
    incoming: quinn::Incoming,
    state: Arc<State>,
    expires: i64,
    local_port: u16,
    p2p: &P2pIngress,
    security: (&TransportTokenGate, &ServerHooks),
) -> Result<()> {
    ensure!(expires > pki::now(), "服务端证书已过期");
    let budget = VISITOR_HANDSHAKE_TIMEOUT;
    let (connection, (send, recv)) = timeout(budget, async {
        let connection = incoming.await?;
        let streams = connection.accept_bi().await?;
        Ok::<_, anyhow::Error>((connection, streams))
    })
    .await??;
    let fingerprint = peer_fingerprint(&connection)?;
    let result = accept_quic_visitor(
        Box::new(QuicStream::new(send, recv)),
        state,
        fingerprint,
        expires,
        (connection.remote_address(), local_port),
        p2p,
        security,
    )
    .await;
    if result.is_ok() {
        // 发送流释放后留出确认时间，便于客户端读完最后的业务帧。
        let _ = timeout(budget, connection.closed()).await;
    }
    result
}

fn peer_fingerprint(connection: &quinn::Connection) -> Result<String> {
    let certificates = connection
        .peer_identity()
        .context("QUIC 缺少访问端证书")?
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| anyhow::anyhow!("QUIC 访问端证书类型无效"))?;
    Ok(pki::fingerprint(
        certificates.first().context("QUIC 证书链为空")?.as_ref(),
    ))
}

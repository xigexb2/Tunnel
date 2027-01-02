//! 统一管理 Endpoint 的 QUIC 套接字、接入限制和会话终止

use anyhow::{Context, Result, ensure};
use quinn::{
    Connection, Endpoint, EndpointConfig, Runtime, TokioRuntime, TransportConfig,
    crypto::rustls::{HandshakeData, QuicServerConfig},
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    sync::{Semaphore, oneshot, watch},
    task::JoinSet,
    time::timeout,
};
use tunnel_device_identity::ActiveIdentity;
use tunnel_protocol::endpoint_ingress::{Kind, Route};
use tunnel_transport::{self as wire, QuicStream, ReleasableSocket};

use super::{
    ingress_http3,
    ingress_listener::ListenerHandle,
    ingress_stream::{self, Target},
};
use crate::security::EndpointSecurity;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const MAX_STREAMS: u16 = 16;
// 所有端口共用接入限额，避免每增加一个端口就放大内存和并发预算
static CONNECTIONS: Semaphore = Semaphore::const_new(512);
static RAW_STREAMS: Semaphore = Semaphore::const_new(1024);

pub(super) struct Ingress {
    pub(super) route: Route,
    grant: watch::Receiver<uuid::Uuid>,
    gateway: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
    pub(super) security: EndpointSecurity,
}

struct Listener {
    endpoint: Endpoint,
    socket: Arc<ReleasableSocket>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        // Quinn 的连接排空期可能超过重新绑定间隔，租约撤回时须立即交还端口
        self.endpoint.close(0_u8.into(), b"");
        self.socket.release();
    }
}

pub(super) async fn bind(
    mut route: Route,
    grant: uuid::Uuid,
    gateway: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
) -> Result<ListenerHandle> {
    let alpn = match route.kind {
        Kind::Http3 => b"h3".as_slice(),
        Kind::Quic => b"tunnel-quic".as_slice(),
        _ => anyhow::bail!("QUIC 入口协议类型无效"),
    };
    // 证书和安全策略只在绑定时解析，业务任务共享已编译的快照
    let materials = route.security.take();
    let security = EndpointSecurity::new(route.kind, materials.as_ref())?;
    let mut tls = ingress_stream::build_server_config(materials.as_ref(), alpn)?;
    tls.max_early_data_size = 0;
    let crypto = QuicServerConfig::with_initial(Arc::new(tls), tunnel_pki::quic_initial_suite())?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = TransportConfig::default();
    let uni = if route.kind == Kind::Http3 { 16_u8 } else { 0 };
    transport
        .crypto_buffer_size(tunnel_pki::QUIC_CRYPTO_BUFFER_BYTES)
        .max_concurrent_bidi_streams(MAX_STREAMS.into())
        .max_concurrent_uni_streams(uni.into())
        .stream_receive_window((64_u32 * 1024).into())
        .receive_window((512_u32 * 1024).into())
        .send_window(512 * 1024)
        .max_idle_timeout(Some(Duration::from_secs(60).try_into()?))
        .datagram_receive_buffer_size(None);
    config
        .transport_config(Arc::new(transport))
        .migration(false);
    let socket = wire::bind_udp(route.listen)
        .with_context(|| format!("绑定 Endpoint QUIC 入口 {}", route.listen))?;
    let runtime = Arc::new(TokioRuntime);
    let socket = ReleasableSocket::new(runtime.wrap_udp_socket(socket)?);
    let endpoint = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        Some(config),
        socket.clone(),
        runtime,
    )
    .context("初始化 Endpoint QUIC 入口")?;
    let id = route.id;
    let (tx, grant) = watch::channel(grant);
    let ingress = Arc::new(Ingress {
        route,
        grant,
        gateway,
        identity,
        security,
    });
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(run(Listener { endpoint, socket }, ingress, stopped));
    Ok(ListenerHandle::from_parts(id, stop, task).with_grant(tx))
}

async fn run(listener: Listener, ingress: Arc<Ingress>, mut stopped: oneshot::Receiver<()>) {
    let mut tasks = JoinSet::new();
    let local = ingress.route.listen;
    loop {
        tokio::select! {
            biased;
            _ = &mut stopped => break,
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::warn!(%local, %error, "Endpoint QUIC 连接任务异常");
            },
            incoming = listener.endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let peer = incoming.remote_address();
                if !ingress.security.allows(peer, local.port()) {
                    incoming.refuse();
                    continue;
                }
                if incoming.may_retry() {
                    if let Err(error) = incoming.retry() {
                        tracing::debug!(%peer, %local, %error, "Endpoint QUIC 地址验证失败");
                    }
                    continue;
                }
                let Ok(permit) = CONNECTIONS.try_acquire() else {
                    incoming.refuse();
                    continue;
                };
                let ingress = ingress.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = accept(incoming, ingress).await {
                        tracing::debug!(%peer, %local, %error, "Endpoint QUIC 连接结束");
                    }
                });
            }
        }
    }
    tasks.shutdown().await;
}

async fn accept(incoming: quinn::Incoming, ingress: Arc<Ingress>) -> Result<()> {
    // 握手期限只包裹协商过程，已建立的长连接遵守空闲超时及入口租约
    let connection = timeout(HANDSHAKE_TIMEOUT, incoming)
        .await
        .context("QUIC 握手超时")??;
    let handshake = connection
        .handshake_data()
        .context("QUIC 缺少握手信息")?
        .downcast::<HandshakeData>()
        .map_err(|_| anyhow::anyhow!("QUIC 握手信息格式无效"))?;
    let name = handshake
        .server_name
        .as_deref()
        .context("QUIC 入口要求 TLS SNI")?;
    ensure!(
        name.trim_end_matches('.')
            .eq_ignore_ascii_case(ingress.route.host.trim_end_matches('.')),
        "QUIC SNI 与入口主机不匹配"
    );
    if ingress.route.kind == Kind::Http3 {
        return ingress_http3::serve(connection, ingress).await;
    }
    raw_streams(connection, ingress).await
}

/// 每条双向流独立申请业务通道，同一连接内已完成的流及时释放预算
async fn raw_streams(connection: Connection, ingress: Arc<Ingress>) -> Result<()> {
    let mut streams = JoinSet::new();
    let peer = connection.remote_address();
    loop {
        tokio::select! {
            biased;
            _ = connection.closed() => break,
            Some(result) = streams.join_next() => if let Err(error) = result {
                tracing::warn!(%peer, %error, "Endpoint QUIC 流任务异常");
            },
            pair = connection.accept_bi(), if streams.len() < usize::from(MAX_STREAMS) => {
                let (send, recv) = pair?;
                ensure!(connection.remote_address() == peer, "QUIC 来源地址已改变");
                let Ok(permit) = RAW_STREAMS.try_acquire() else {
                    connection.close(1_u8.into(), b"busy");
                    break;
                };
                let target = ingress.target(peer);
                let local = ingress.route.listen;
                streams.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = target.bridge(Box::new(QuicStream::new(send, recv))).await {
                        tracing::debug!(%peer, %local, %error, "Endpoint QUIC 转发失败");
                    }
                });
            }
        }
    }
    streams.shutdown().await;
    Ok(())
}

impl Ingress {
    /// QUIC 和 HTTP/3 与 TCP 同样绑定真实来源、入口授权和当前身份
    pub(super) fn target(&self, peer: SocketAddr) -> Arc<Target> {
        Arc::new(Target {
            peer,
            path: self.route.target_path.clone(),
            grant: self.grant.clone(),
            endpoint: self.gateway.clone(),
            identity: self.identity.clone(),
        })
    }
}

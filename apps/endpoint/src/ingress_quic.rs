//! Endpoint QUIC 入口。每条 QUIC 双向流对应一条受授权的 TCP 业务流。

use anyhow::{Context, Result};
use quinn::{Endpoint, TransportConfig, crypto::rustls::QuicServerConfig};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{oneshot, watch},
    task::JoinSet,
    time::timeout,
};
use tunnel_device_identity::ActiveIdentity;
use tunnel_protocol::{
    Request,
    endpoint_ingress::{Kind, Route},
};
use tunnel_transport::QuicStream;

use super::{ingress_listener::ListenerHandle, ingress_stream};
use crate::security;

const MAX_CONNECTIONS: usize = 512;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// 绑定 Endpoint 的 QUIC 入口并启动连接接收任务。
pub(super) async fn bind(
    route: Route,
    grant: uuid::Uuid,
    gateway_endpoint: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
) -> Result<ListenerHandle> {
    let alpn = match route.kind {
        Kind::Http3 => b"h3".as_slice(),
        Kind::Quic => b"tunnel-quic".as_slice(),
        _ => anyhow::bail!("QUIC 入口协议类型无效"),
    };
    let tls = ingress_stream::build_server_config(route.security.as_ref(), alpn)?;
    let endpoint_security = security::EndpointSecurity::new(route.kind, route.security.as_ref())?;
    let crypto = QuicServerConfig::with_initial(Arc::new(tls), tunnel_pki::quic_initial_suite())?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(32_u8.into())
        .max_concurrent_uni_streams(16_u8.into())
        .max_idle_timeout(Some(Duration::from_secs(60).try_into()?))
        .datagram_receive_buffer_size(None);
    config.transport_config(Arc::new(transport));
    config.migration(false);
    let endpoint = Endpoint::server(config, route.listen)
        .with_context(|| format!("绑定 Endpoint QUIC 入口 {}", route.listen))?;
    let (stop, stopped) = oneshot::channel();
    let id = route.id;
    let task = tokio::spawn(run(
        endpoint,
        route,
        grant,
        gateway_endpoint,
        identity,
        endpoint_security,
        stopped,
    ));
    Ok(ListenerHandle::from_parts(id, stop, task))
}

async fn run(
    endpoint: Endpoint,
    route: Route,
    grant: uuid::Uuid,
    gateway_endpoint: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
    endpoint_security: security::EndpointSecurity,
    mut stopped: oneshot::Receiver<()>,
) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut stopped => break,
            Some(result) = tasks.join_next() => {
                if let Err(error) = result {
                    tracing::debug!(%error, "Endpoint QUIC 业务任务退出");
                }
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                if incoming.may_retry() {
                    if let Err(error) = incoming.retry() {
                        tracing::debug!(%error, "Endpoint QUIC 地址验证失败");
                    }
                    continue;
                }
                if tasks.len() >= MAX_CONNECTIONS {
                    incoming.refuse();
                    continue;
                }
                let route = route.clone();
                let identity = identity.clone();
                let endpoint_name = gateway_endpoint.clone();
                if !endpoint_security.allows(incoming.remote_address(), route.listen.port()) {
                    incoming.refuse();
                    continue;
                }
                tasks.spawn(async move {
                    let result = timeout(HANDSHAKE_TIMEOUT, async {
                        let connection = incoming.await?;
                        serve_connection(connection, route, grant, endpoint_name, identity).await
                    }).await;
                    if let Err(error) = result {
                        tracing::debug!(%error, "Endpoint QUIC 业务连接结束");
                    }
                });
            }
        }
    }
    endpoint.close(0_u8.into(), b"endpoint stopped");
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

async fn serve_connection(
    connection: quinn::Connection,
    route: Route,
    grant: uuid::Uuid,
    gateway_endpoint: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
) -> Result<()> {
    let peer = connection.remote_address();
    let (send, recv) = connection
        .accept_bi()
        .await
        .context("Endpoint QUIC 未收到业务流")?;
    let stream = Box::new(QuicStream::new(send, recv)) as Box<dyn tunnel_transport::Io>;
    let id = identity.borrow().clone();
    let fallback_endpoint = gateway_endpoint.clone();
    let fallback_route = route.clone();
    let fallback_id = id.clone();
    let fallback_request = Request::VisitManagedSource {
        grant,
        kind: tunnel_protocol::managed_visitors::Kind::Tcp,
        peer,
    };
    // QUIC 原生业务与 Client 的 TCP 映射共用同一条有界访问授权，直连失败时
    // 由 Endpoint 复用已接收的 QUIC 流回退 Server 中继，首包不会丢失。
    tunnel_client_runtime::endpoint_direct_or_relay(
        &gateway_endpoint,
        &id,
        &route.target_path,
        grant,
        stream,
        Duration::from_millis(2000),
        move |stream| {
            Box::pin(async move {
                let mut socket = timeout(
                    Duration::from_secs(5),
                    tunnel_transport::connect_visitor(
                        &fallback_endpoint,
                        &fallback_route.target_path,
                        &fallback_id.tls,
                        false,
                        &fallback_request,
                    ),
                )
                .await
                .context("Endpoint QUIC 中继连接超时")??;
                tunnel_transport::send(&mut socket, &fallback_request).await?;
                match tunnel_transport::receive(&mut socket).await? {
                    tunnel_protocol::Response::Ready => {}
                    tunnel_protocol::Response::Error { message } => {
                        anyhow::bail!("Server 拒绝 Endpoint QUIC 入口: {message}")
                    }
                    _ => anyhow::bail!("Server 未确认 Endpoint QUIC 入口连接"),
                }
                let (rd, wr) = tokio::io::split(stream);
                tunnel_transport::stream_bridge_metered(socket, rd, wr, |_| {}, |_| {}).await
            })
        },
    )
    .await
}

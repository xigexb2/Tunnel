//! Endpoint HTTP/3 入口。HTTP/3 请求在本地完成安全检查，再转成 HTTP/1.1 字节流。

use anyhow::{Context, Result, ensure};
use bytes::{Buf, Bytes};
use h3::server::RequestResolver;
use quinn::{
    Endpoint, TransportConfig,
    crypto::rustls::{HandshakeData, QuicServerConfig},
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    sync::{oneshot, watch},
    task::JoinSet,
    time::timeout,
};
use tunnel_device_identity::ActiveIdentity;
use tunnel_protocol::{
    Request,
    endpoint_ingress::{Kind, Route},
};
use tunnel_transport as wire;

use super::{ingress_listener::ListenerHandle, ingress_stream};
#[path = "ingress_http3_response.rs"]
mod response;
use crate::security;

type Incoming = RequestResolver<h3_quinn::Connection, Bytes>;
const MAX_CONNECTIONS: usize = 256;
const MAX_REQUESTS: usize = 128;
const MAX_BODY: usize = 8 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) async fn bind(
    route: Route,
    grant: uuid::Uuid,
    gateway_endpoint: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
) -> Result<ListenerHandle> {
    let tls = ingress_stream::build_server_config(route.security.as_ref(), b"h3")?;
    let crypto = QuicServerConfig::with_initial(Arc::new(tls), tunnel_pki::quic_initial_suite())?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = TransportConfig::default();
    transport
        .max_concurrent_bidi_streams((MAX_REQUESTS as u16).into())
        .max_concurrent_uni_streams(16_u8.into())
        .max_idle_timeout(Some(Duration::from_secs(60).try_into()?))
        .datagram_receive_buffer_size(None);
    config.transport_config(Arc::new(transport));
    config.migration(false);
    let endpoint = Endpoint::server(config, route.listen)
        .with_context(|| format!("绑定 Endpoint HTTP/3 入口 {}", route.listen))?;
    let security = security::EndpointSecurity::new(Kind::Http3, route.security.as_ref())?;
    let (stop, stopped) = oneshot::channel();
    let id = route.id;
    let task = tokio::spawn(run(
        endpoint,
        route,
        grant,
        gateway_endpoint,
        identity,
        security,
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
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::debug!(%error, "Endpoint HTTP/3 业务任务退出");
            },
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let peer = incoming.remote_address();
                if !endpoint_security.allows(peer, route.listen.port()) || tasks.len() >= MAX_CONNECTIONS {
                    incoming.refuse();
                    continue;
                }
                if incoming.may_retry() {
                    let _ = incoming.retry();
                    continue;
                }
                let route = route.clone();
                let identity = identity.clone();
                let endpoint_name = gateway_endpoint.clone();
                let security = endpoint_security.clone();
                tasks.spawn(async move {
                    let result = timeout(HANDSHAKE_TIMEOUT, async {
                        let connection = incoming.await?;
                        serve_connection(connection, route, grant, endpoint_name, identity, security).await
                    }).await;
                    if let Err(error) = result {
                        tracing::debug!(%error, "Endpoint HTTP/3 连接结束");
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
    endpoint_security: security::EndpointSecurity,
) -> Result<()> {
    let peer = connection.remote_address();
    let handshake = connection
        .handshake_data()
        .context("HTTP/3 TLS 缺少握手信息")?
        .downcast::<HandshakeData>()
        .map_err(|_| anyhow::anyhow!("HTTP/3 TLS 握手信息格式无效"))?;
    let server_name = handshake
        .server_name
        .as_deref()
        .context("HTTP/3 要求 TLS SNI")?;
    ensure!(
        server_name
            .trim_end_matches('.')
            .eq_ignore_ascii_case(route.host.trim_end_matches('.')),
        "HTTP/3 SNI 与入口主机不匹配"
    );
    let mut builder = h3::server::builder();
    builder.max_field_section_size(32 * 1024);
    let mut http = timeout(
        HANDSHAKE_TIMEOUT,
        builder.build(h3_quinn::Connection::new(connection.clone())),
    )
    .await??;
    let mut requests = JoinSet::new();
    while let Some(resolver) = http.accept().await? {
        if requests.len() >= MAX_REQUESTS {
            break;
        }
        let route = route.clone();
        let endpoint = gateway_endpoint.clone();
        let identity = identity.clone();
        let security = endpoint_security.clone();
        requests.spawn(async move {
            if let Err(error) =
                handle_request(resolver, peer, route, grant, endpoint, identity, security).await
            {
                tracing::debug!(%peer, %error, "Endpoint HTTP/3 请求结束");
            }
        });
    }
    requests.abort_all();
    while requests.join_next().await.is_some() {}
    Ok(())
}

async fn handle_request(
    resolver: Incoming,
    peer: SocketAddr,
    route: Route,
    grant: uuid::Uuid,
    gateway_endpoint: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
    endpoint_security: security::EndpointSecurity,
) -> Result<()> {
    let (request, stream) = timeout(HANDSHAKE_TIMEOUT, resolver.resolve_request()).await??;
    let (mut reply, mut body_stream) = stream.split();
    let raw = request_bytes(&request, &mut body_stream).await?;
    let checked = inspect_request(raw, peer, route.listen, &route, &endpoint_security).await?;
    let response = forward_bytes(checked, peer, route, grant, gateway_endpoint, identity).await?;
    response::write(&mut reply, &response).await
}

async fn request_bytes(
    request: &hyper::Request<()>,
    body: &mut h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
) -> Result<Vec<u8>> {
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", |value| value.as_str());
    let host = request
        .headers()
        .get("host")
        .and_then(|value| value.to_str().ok())
        .or_else(|| request.uri().authority().map(|value| value.as_str()))
        .context("HTTP/3 请求缺少 Host")?;
    let mut result = format!(
        "{} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n",
        request.method()
    )
    .into_bytes();
    for (name, value) in request.headers() {
        if name.as_str().eq_ignore_ascii_case("host") || name.as_str().starts_with(':') {
            continue;
        }
        if matches!(
            name.as_str(),
            "connection" | "upgrade" | "transfer-encoding" | "content-length"
        ) {
            continue;
        }
        result.extend_from_slice(name.as_str().as_bytes());
        result.extend_from_slice(b": ");
        result.extend_from_slice(value.as_bytes());
        result.extend_from_slice(b"\r\n");
    }
    let mut body_bytes = Vec::new();
    while let Some(mut chunk) = body.recv_data().await? {
        let length = chunk.remaining();
        ensure!(
            body_bytes.len().saturating_add(length) <= MAX_BODY,
            "HTTP/3 请求体过大"
        );
        body_bytes.extend_from_slice(chunk.copy_to_bytes(length).as_ref());
    }
    result.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body_bytes.len()).as_bytes());
    result.extend_from_slice(&body_bytes);
    Ok(result)
}

async fn inspect_request(
    raw: Vec<u8>,
    peer: SocketAddr,
    local: SocketAddr,
    route: &Route,
    endpoint_security: &security::EndpointSecurity,
) -> Result<Vec<u8>> {
    security::validate_http_route(&raw, &route.host, Kind::Http3)?;
    if !endpoint_security.has_waf() {
        return Ok(raw);
    }
    let (mut writer, mut reader) = tokio::io::duplex(raw.len().saturating_add(1));
    writer.write_all(&raw).await?;
    writer.shutdown().await?;
    endpoint_security
        .inspect_http(&mut reader, peer, local)
        .await
}

async fn forward_bytes(
    raw: Vec<u8>,
    peer: SocketAddr,
    route: Route,
    grant: uuid::Uuid,
    gateway_endpoint: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
) -> Result<Vec<u8>> {
    let (mut client, bridge) = tokio::io::duplex(1024 * 1024);
    let bridge_task = tokio::spawn(bridge_to_server(
        bridge,
        peer,
        route,
        grant,
        gateway_endpoint,
        identity,
    ));
    client.write_all(&raw).await?;
    client.shutdown().await?;
    let response = response::read(&mut client).await?;
    bridge_task.await??;
    Ok(response)
}

async fn bridge_to_server(
    stream: tokio::io::DuplexStream,
    peer: SocketAddr,
    route: Route,
    grant: uuid::Uuid,
    endpoint: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
) -> Result<()> {
    let id = identity.borrow().clone();
    let fallback_endpoint = endpoint.clone();
    let fallback_route = route.clone();
    let fallback_id = id.clone();
    let fallback_request = Request::VisitManagedSource {
        grant,
        kind: tunnel_protocol::managed_visitors::Kind::Tcp,
        peer,
    };
    tunnel_client_runtime::endpoint_direct_or_relay(
        &endpoint,
        &id,
        &route.target_path,
        grant,
        Box::new(stream),
        Duration::from_millis(2000),
        move |stream| {
            Box::pin(relay(
                stream,
                fallback_endpoint,
                fallback_route,
                fallback_id,
                fallback_request,
            ))
        },
    )
    .await
}

async fn relay(
    stream: Box<dyn tunnel_transport::Io>,
    endpoint: String,
    route: Route,
    id: Arc<ActiveIdentity>,
    request: Request,
) -> Result<()> {
    let mut socket = timeout(
        Duration::from_secs(5),
        wire::connect_visitor(&endpoint, &route.target_path, &id.tls, false, &request),
    )
    .await
    .context("Endpoint HTTP/3 中继连接超时")??;
    wire::send(&mut socket, &request).await?;
    match wire::receive(&mut socket).await? {
        tunnel_protocol::Response::Ready => {}
        tunnel_protocol::Response::Error { message } => {
            anyhow::bail!("Server 拒绝 HTTP/3 入口: {message}")
        }
        _ => anyhow::bail!("Server 未确认 HTTP/3 入口连接"),
    }
    let (rd, wr) = tokio::io::split(stream);
    wire::stream_bridge_metered(socket, rd, wr, |_| {}, |_| {}).await
}

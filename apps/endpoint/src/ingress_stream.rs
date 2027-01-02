//! Endpoint 字节流入口。TLS 入口只协商 HTTP/1.1，避免未解析的 HTTP/2 绕过安全链。

use anyhow::{Context, Result, ensure};
use rustls::{ServerConfig, version::TLS13};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tunnel_device_identity::ActiveIdentity;
use tunnel_protocol::{
    Request,
    endpoint_ingress::{self, Kind, Route},
};
use tunnel_transport as wire;

use crate::security;

pub(super) fn build_tls(security: Option<&endpoint_ingress::RouteSecurity>) -> Result<TlsAcceptor> {
    let security = security.context("TLS 入口缺少安全材料")?;
    let cert = security
        .certificate_pem
        .as_deref()
        .context("TLS 入口缺少证书")?;
    let key = security
        .private_key_pem
        .as_deref()
        .context("TLS 入口缺少私钥")?;
    let mut certs = Vec::new();
    for item in rustls_pemfile::read_all(&mut cert.as_bytes()) {
        let rustls_pemfile::Item::X509Certificate(cert) = item.context("解析 Endpoint 证书")?
        else {
            anyhow::bail!("证书材料只能包含 X509 证书");
        };
        certs.push(cert);
    }
    ensure!(!certs.is_empty(), "Endpoint 证书链为空");
    let key = rustls_pemfile::private_key(&mut key.as_bytes())
        .context("解析 Endpoint 私钥")?
        .context("Endpoint 私钥为空")?;
    let mut config = ServerConfig::builder_with_provider(tunnel_pki::pqc_provider())
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("Endpoint 证书与私钥不匹配")?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.send_tls13_tickets = 0;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

pub(super) async fn serve_connection(
    stream: TcpStream,
    peer: std::net::SocketAddr,
    tls: Option<TlsAcceptor>,
    route: Route,
    grant: uuid::Uuid,
    endpoint: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
    security: security::EndpointSecurity,
) -> Result<()> {
    stream.set_nodelay(true).ok();
    let incoming: Box<dyn AsyncReadWrite> = match tls {
        Some(acceptor) => Box::new(
            acceptor
                .accept(stream)
                .await
                .context("Endpoint TLS 握手失败")?,
        ),
        None => Box::new(stream),
    };
    let id = identity.borrow().clone();
    // 原始 TCP 和 TLS 入口在读取任何业务字节前尝试 P2P，失败时交回
    // 同一个已接受流，由 ServerRelay 继续承载，避免连接级数据丢失。
    if matches!(route.kind, Kind::Tcp | Kind::Tls) {
        let fallback_route = route.clone();
        let fallback_endpoint = endpoint.clone();
        let fallback_identity = id.clone();
        let fallback_security = security.clone();
        return tunnel_client_runtime::endpoint_direct_or_relay(
            &endpoint,
            &id,
            &route.target_path,
            grant,
            incoming,
            Duration::from_millis(2000),
            move |incoming| {
                Box::pin(relay_to_server(
                    incoming,
                    peer,
                    fallback_route,
                    grant,
                    fallback_endpoint,
                    fallback_identity,
                    fallback_security,
                    false,
                ))
            },
        )
        .await;
    }
    relay_to_server(incoming, peer, route, grant, endpoint, id, security, true).await
}

async fn relay_to_server(
    incoming: Box<dyn AsyncReadWrite>,
    peer: std::net::SocketAddr,
    route: Route,
    grant: uuid::Uuid,
    endpoint: String,
    identity: Arc<ActiveIdentity>,
    security: security::EndpointSecurity,
    inspect_http: bool,
) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(incoming);
    let prefix = if inspect_http && security::is_http_kind(route.kind) {
        let prefix = if security.has_waf() {
            security.inspect_http(&mut rd, peer, route.listen).await?
        } else {
            security::read_http_prefix(&mut rd, security::MAX_HTTP_HEADERS, 0).await?
        };
        security::validate_http_route(&prefix, &route.host, route.kind)?;
        prefix
    } else {
        Vec::new()
    };
    let request = Request::VisitManaged {
        grant,
        kind: visitor_kind(route.kind),
    };
    let mut socket = timeout(
        Duration::from_secs(5),
        wire::connect_visitor(
            &endpoint,
            &route.target_path,
            &identity.tls,
            false,
            &request,
        ),
    )
    .await
    .context("连接服务端访问通道超时")??;
    wire::send(&mut socket, &request).await?;
    match wire::receive(&mut socket).await? {
        tunnel_protocol::Response::Ready => {}
        tunnel_protocol::Response::Error { message } => {
            anyhow::bail!("服务端拒绝 Endpoint 入口: {message}")
        }
        _ => anyhow::bail!("服务端未确认 Endpoint 入口连接"),
    }
    if !prefix.is_empty() {
        socket.write_all(&prefix).await?;
    }
    wire::stream_bridge_metered(socket, rd, wr, |_| {}, |_| {}).await
}

fn visitor_kind(kind: Kind) -> tunnel_protocol::managed_visitors::Kind {
    match kind {
        Kind::Tcp | Kind::Tls | Kind::Http | Kind::Https | Kind::Ws | Kind::Wss => {
            tunnel_protocol::managed_visitors::Kind::Tcp
        }
        Kind::Udp | Kind::TlsUdp | Kind::Http3 | Kind::Quic => {
            tunnel_protocol::managed_visitors::Kind::Udp
        }
    }
}

trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

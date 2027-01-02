//! Endpoint 字节流入口。TLS 入口只协商 HTTP/1.1，避免未解析的 HTTP/2 绕过安全链。

use anyhow::{Context, Result, ensure};
use rustls::{ServerConfig, version::TLS13};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context as PollContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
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

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) fn build_server_config(
    security: Option<&endpoint_ingress::RouteSecurity>,
    alpn: &[u8],
) -> Result<ServerConfig> {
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
    config.alpn_protocols = vec![alpn.to_vec()];
    config.send_tls13_tickets = 0;
    Ok(config)
}

pub(super) fn build_tls(security: Option<&endpoint_ingress::RouteSecurity>) -> Result<TlsAcceptor> {
    Ok(TlsAcceptor::from(Arc::new(build_server_config(
        security,
        b"http/1.1",
    )?)))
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
            timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream))
                .await
                .context("Endpoint TLS 握手超时")?
                .context("Endpoint TLS 握手失败")?,
        ),
        None => Box::new(stream),
    };
    let id = identity.borrow().clone();
    // HTTP/WSS 先完成本地 Host/WAF 校验，再把已读取的请求前缀封装回流，
    // 这样直连失败回退时不会丢失任何已经检查过的业务字节。
    let incoming = if security::is_http_kind(route.kind) {
        let mut incoming = incoming;
        let prefix = if security.has_waf() {
            security
                .inspect_http(&mut incoming, peer, route.listen)
                .await?
        } else {
            security::read_http_prefix(&mut incoming, security::MAX_HTTP_HEADERS, 0).await?
        };
        security::validate_http_route(&prefix, &route.host, route.kind)?;
        Box::new(PrefixedIo {
            prefix,
            offset: 0,
            inner: incoming,
        }) as Box<dyn AsyncReadWrite>
    } else {
        incoming
    };
    // 所有 TCP 类 Endpoint 入口均先尝试 P2P。Server 仅在握手、签名租约
    // 和目标客户端授权全部通过后提交直连，否则沿用同一流量回退中继。
    if matches!(
        route.kind,
        Kind::Tcp | Kind::Tls | Kind::Http | Kind::Https | Kind::Ws | Kind::Wss
    ) {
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
                ))
            },
        )
        .await;
    }
    relay_to_server(incoming, peer, route, grant, endpoint, id, security).await
}

async fn relay_to_server(
    incoming: Box<dyn AsyncReadWrite>,
    peer: std::net::SocketAddr,
    route: Route,
    grant: uuid::Uuid,
    endpoint: String,
    identity: Arc<ActiveIdentity>,
    _security: security::EndpointSecurity,
) -> Result<()> {
    let (rd, wr) = tokio::io::split(incoming);
    // Endpoint 已经在本地完成安全组和 WAF 检查，仍需把真实公网来源地址
    // 传给服务端，让服务端四层安全组、审计和活动会话使用同一来源。
    let request = Request::VisitManagedSource {
        grant,
        kind: visitor_kind(route.kind),
        peer,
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
    wire::stream_bridge_metered(socket, rd, wr, |_| {}, |_| {}).await
}

fn visitor_kind(kind: Kind) -> tunnel_protocol::managed_visitors::Kind {
    match kind {
        Kind::Tcp | Kind::Tls | Kind::Http | Kind::Https | Kind::Ws | Kind::Wss => {
            tunnel_protocol::managed_visitors::Kind::Tcp
        }
        Kind::Udp | Kind::TlsUdp => tunnel_protocol::managed_visitors::Kind::Udp,
        Kind::Http3 | Kind::Quic => tunnel_protocol::managed_visitors::Kind::Tcp,
    }
}

/// 将已经通过 WAF/Host 校验的请求前缀重新放回双工流。
struct PrefixedIo {
    prefix: Vec<u8>,
    offset: usize,
    inner: Box<dyn AsyncReadWrite>,
}

impl AsyncRead for PrefixedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let length = (self.prefix.len() - self.offset).min(buffer.remaining());
            buffer.put_slice(&self.prefix[self.offset..self.offset + length]);
            self.offset += length;
            Poll::Ready(Ok(()))
        } else {
            Pin::new(&mut *self.inner).poll_read(cx, buffer)
        }
    }
}

impl AsyncWrite for PrefixedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.get_mut().inner).poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}

trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

//! Endpoint 字节流入口。将公网 TLS 和设备间的 PQC 认证域隔离。

use anyhow::{Context, Result, ensure};
use rustls::{
    ServerConfig,
    client::verify_server_name,
    crypto::aws_lc_rs,
    pki_types::ServerName,
    server::{ClientHello, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
    version::TLS13,
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpStream, sync::watch, time::timeout};
use tokio_rustls::TlsAcceptor;
use tunnel_device_identity::ActiveIdentity;
use tunnel_protocol::{
    Request,
    endpoint_ingress::{self, Route},
    managed_visitors::Kind,
};
use tunnel_transport as wire;

use crate::security;

#[path = "ingress_http1.rs"]
mod http1;
pub(super) use http1::{Check, Payload, forward_http};

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// 只为证书 SAN 覆盖的业务域名提供握手，额外的路由约束由各协议入口校验。
#[derive(Debug)]
struct BusinessCertificate(Arc<CertifiedKey>);

impl ResolvesServerCert for BusinessCertificate {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = ServerName::try_from(hello.server_name()?).ok()?;
        let leaf = ParsedCertificate::try_from(self.0.end_entity_cert().ok()?).ok()?;
        verify_server_name(&leaf, &name).ok()?;
        Some(self.0.clone())
    }
}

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
    // 与网关的公网业务证书保持一致，设备证书和设备协商仍由独立的 PQC 配置负责。
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
        aws_lc_rs::kx_group::SECP384R1,
    ];
    let certificate = CertifiedKey::from_der(certs, key, &provider).context("加载业务私钥失败")?;
    certificate
        .keys_match()
        .context("Endpoint 证书与私钥不匹配")?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(BusinessCertificate(Arc::new(certificate))));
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
    peer: SocketAddr,
    tls: Option<TlsAcceptor>,
    route: Route,
    grant: watch::Receiver<uuid::Uuid>,
    endpoint: String,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
    security: security::EndpointSecurity,
) -> Result<()> {
    stream.set_nodelay(true).ok();
    let local = stream.local_addr()?;
    let incoming: Box<dyn wire::Io> = match tls {
        Some(acceptor) => {
            let tls = timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream))
                .await
                .context("Endpoint TLS 握手超时")?
                .context("Endpoint TLS 握手失败")?;
            let name = tls.get_ref().1.server_name().context("业务 TLS 缺少 SNI")?;
            ensure!(
                name.trim_end_matches('.')
                    .eq_ignore_ascii_case(route.host.trim_end_matches('.')),
                "业务 TLS 的 SNI 与入口主机不匹配"
            );
            Box::new(tls)
        }
        None => Box::new(stream),
    };
    let target = Arc::new(Target {
        peer,
        path: route.target_path,
        grant,
        endpoint,
        identity,
    });
    if security::is_http_kind(route.kind) {
        let service = http1::Service {
            local,
            host: route.host,
            prefix: route.path,
            kind: route.kind,
            security,
            target,
        };
        return service.serve(incoming).await;
    }
    target.bridge(incoming).await
}

/// 连接上下文只保留访问授权和身份观察器。HTTP 每次请求使用当前设备证书。
pub(super) struct Target {
    pub(super) peer: SocketAddr,
    pub(super) path: String,
    pub(super) grant: watch::Receiver<uuid::Uuid>,
    pub(super) endpoint: String,
    pub(super) identity: watch::Receiver<Arc<ActiveIdentity>>,
}

impl Target {
    pub(super) async fn bridge(self: Arc<Self>, incoming: Box<dyn wire::Io>) -> Result<()> {
        let id = self.identity.borrow().clone();
        // 复用连接的新请求读取最新授权。一次请求的直连尝试和中继回退使用同一份授权。
        let grant = *self.grant.borrow();
        let direct = tunnel_client_runtime::endpoint_direct(
            &self.endpoint,
            &id,
            &self.path,
            grant,
            self.peer,
            tunnel_protocol::Kind::Tcp,
        )
        .await;
        match direct {
            Some(direct) => direct.bridge(incoming).await,
            None => self.relay(incoming, &id, grant).await,
        }
    }

    async fn relay(
        &self,
        incoming: Box<dyn wire::Io>,
        id: &ActiveIdentity,
        grant: uuid::Uuid,
    ) -> Result<()> {
        let request = Request::VisitManagedSource {
            grant,
            kind: Kind::Tcp,
            peer: self.peer,
        };
        // 拨号、凭据提交和 Ready 等待共享同一预算，成功后不限制业务流寿命。
        let socket = timeout(Duration::from_secs(10), async {
            let mut socket =
                wire::connect_visitor(&self.endpoint, &self.path, &id.tls, false, &request).await?;
            wire::send(&mut socket, &request).await?;
            match wire::receive(&mut socket).await? {
                tunnel_protocol::Response::Ready => Ok(socket),
                tunnel_protocol::Response::Error { message } => {
                    anyhow::bail!("服务端拒绝 Endpoint 入口: {message}")
                }
                _ => anyhow::bail!("服务端未确认 Endpoint 入口连接"),
            }
        })
        .await
        .context("Endpoint 中继握手超时")??;
        let (rd, wr) = tokio::io::split(incoming);
        wire::stream_bridge_metered(socket, rd, wr, |_| {}, |_| {}).await
    }
}

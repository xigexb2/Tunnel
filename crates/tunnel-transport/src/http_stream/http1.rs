//! 双向 TLS 上用 HTTP/1.1 升级为有界的设备业务帧。

use crate::{
    ClientConnector, IO_TIMEOUT_SECS, Io, Socket, generation_header, peer_generation, tune_tcp,
};
use anyhow::{Context, Result, ensure};
use http_body_util::Empty;
use hyper::{
    Request, StatusCode, Version,
    body::Bytes,
    header::{AUTHORIZATION, CONNECTION, HOST, UPGRADE},
};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::{sync::Arc, time::Duration};
use tokio::{task::JoinSet, time::timeout};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::http::Uri;
use tunnel_protocol::{
    OIDC_ACCESS_HEADER, PEER_GENERATION_HEADER, binary::envelope::Protocol, validate_path,
};

pub const H1_ALPN: &[u8] = b"xigexb-visitor/http1-msgpack/1";
pub const H1_UPGRADE: &str = "xigexb-tunnel.h1.msgpack.v1";
pub const H1_OUTER_UPGRADE: &str = "xigexb-tunnel.inner-tls.h1.msgpack.v1";

pub async fn connect(endpoint: &str, path: &str, connector: &ClientConnector) -> Result<Socket> {
    validate_path(path)?;
    let endpoint: Uri = endpoint.parse()?;
    let authority = endpoint.authority().context("HTTP/1.1 业务入口缺少主机")?;
    ensure!(
        matches!(endpoint.scheme_str(), Some("https+h1" | "http" | "http+h1"))
            && endpoint.path() == "/"
            && endpoint.query().is_none()
            && !authority.as_str().contains('@'),
        "HTTP/1.1 业务入口地址无效"
    );
    let hostname = authority.host().trim_matches(['[', ']']);
    let plain = endpoint.scheme_str() != Some("https+h1");
    let port = endpoint.port_u16().unwrap_or(if plain { 80 } else { 443 });
    let name = ServerName::try_from(hostname.to_owned())?;
    timeout(Duration::from_secs(IO_TIMEOUT_SECS), async {
        let tcp = connector.dialer.connect_tcp(hostname, port).await?;
        tune_tcp(&tcp);
        let carrier: Box<dyn Io> = Box::new(tcp);
        let carrier = if plain {
            open_outer(carrier, authority.as_str(), path).await?
        } else {
            carrier
        };
        let mut config = (**connector.tls.config()).clone();
        config.alpn_protocols = vec![H1_ALPN.to_vec()];
        let tls = TlsConnector::from(Arc::new(config))
            .connect(name, carrier)
            .await?;
        ensure!(
            tls.get_ref().1.alpn_protocol() == Some(H1_ALPN),
            "网关未协商原生 HTTP/1.1"
        );
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        let mut driver = JoinSet::new();
        driver.spawn(connection.with_upgrades());
        let mut request = Request::builder()
            .version(Version::HTTP_11)
            .uri(path)
            .header(HOST, authority.as_str())
            .header(CONNECTION, "upgrade")
            .header(UPGRADE, H1_UPGRADE)
            .header(PEER_GENERATION_HEADER, generation_header())
            .header(AUTHORIZATION, connector.token.header())
            .body(Empty::<Bytes>::new())?;
        if let Some(token) = crate::oidc_token::load().await? {
            request.headers_mut().insert(OIDC_ACCESS_HEADER, token);
        }
        let mut response = sender.send_request(request).await?;
        ensure!(
            response.status() == StatusCode::SWITCHING_PROTOCOLS
                && response
                    .headers()
                    .get(UPGRADE)
                    .is_some_and(|value| value == H1_UPGRADE),
            "网关拒绝原生 HTTP/1.1 业务升级"
        );
        peer_generation(response.headers())?;
        let stream = hyper::upgrade::on(&mut response).await?;
        Ok(Socket::native(Box::new(TokioIo::new(stream))).with_protocol(Protocol::Visitor))
    })
    .await
    .context("建立原生 HTTP/1.1 业务连接超时")?
}

/// 外层只完成路径和升级协议匹配，TLS 身份及业务授权在内层处理。
pub(super) async fn open_outer(
    carrier: Box<dyn Io>,
    authority: &str,
    path: &str,
) -> Result<Box<dyn Io>> {
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(carrier)).await?;
    let mut driver = JoinSet::new();
    driver.spawn(connection.with_upgrades());
    let request = Request::builder()
        .version(Version::HTTP_11)
        .method(hyper::Method::OPTIONS)
        .uri(path)
        .header(HOST, authority)
        .header(CONNECTION, "upgrade")
        .header(UPGRADE, H1_OUTER_UPGRADE)
        .header(PEER_GENERATION_HEADER, generation_header())
        .body(Empty::<Bytes>::new())?;
    let mut response = sender.send_request(request).await?;
    ensure!(
        response.status() == StatusCode::SWITCHING_PROTOCOLS
            && response
                .headers()
                .get(UPGRADE)
                .is_some_and(|value| value == H1_OUTER_UPGRADE),
        "网关拒绝 HTTP 内层 TLS 承载升级"
    );
    peer_generation(response.headers())?;
    let io = hyper::upgrade::on(&mut response).await?;
    Ok(Box::new(TokioIo::new(io)))
}

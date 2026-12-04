//! 通过验证服务端证书的 HTTPS 连接申请设备身份。

use crate::{DialConfig, dialer::Dialer, tune_tcp};
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Full, Limited};
use hyper::http::uri::Authority;
use hyper::{Request as HttpRequest, body::Bytes, header};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{sync::Arc, time::Duration};
use tokio::{task::JoinSet, time::timeout};
use tokio_rustls::TlsConnector;
use tunnel_protocol::{
    IO_TIMEOUT_SECS, MAX_FRAME,
    device_key::{PATH, Request, Response},
};

pub async fn issue(
    endpoint: &str,
    additional_root: Option<&str>,
    dial: &DialConfig,
    request: &Request,
) -> Result<Response> {
    let authority = endpoint_authority(endpoint)?;
    timeout(
        Duration::from_secs(IO_TIMEOUT_SECS),
        issue_web(&authority, additional_root, dial, request),
    )
    .await
    .context("HTTPS 设备签发超时")?
}

/// 校验客户端配置后，签发连接沿用相同的 HTTPS 地址规则。
pub fn validate_endpoint(endpoint: &str) -> Result<()> {
    endpoint_authority(endpoint).map(drop)
}

fn endpoint_authority(endpoint: &str) -> Result<Authority> {
    let invalid = "服务端 Web 地址须为 https://主机[:端口]";
    let address = endpoint.strip_prefix("https://").context(invalid)?;
    let authority: Authority = address.parse().context(invalid)?;
    ensure!(
        !address.contains(['/', '?', '#', '@'])
            && !authority.host().is_empty()
            && (authority.as_str() == authority.host()
                || authority.port_u16().is_some_and(|port| port != 0)),
        "{invalid}"
    );
    Ok(authority)
}

async fn issue_web(
    authority: &Authority,
    additional_root: Option<&str>,
    dial: &DialConfig,
    request: &Request,
) -> Result<Response> {
    let host = authority.host().trim_matches(['[', ']']);
    let name = ServerName::try_from(host.to_owned())?;
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(root) = additional_root {
        for certificate in tunnel_pki::certificates(root)? {
            roots.add(certificate)?;
        }
    }
    let mut config = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols.push(b"http/1.1".to_vec());
    config.resumption = rustls::client::Resumption::disabled();
    let dialer = Dialer::new(dial)?;
    let socket = dialer
        .connect_tcp(host, authority.port_u16().unwrap_or(443))
        .await
        .context("连接 HTTPS 设备签发入口")?;
    tune_tcp(&socket);
    let tls = TlsConnector::from(Arc::new(config))
        .connect(name, socket)
        .await
        .context("验证 HTTPS 设备签发入口证书")?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
    let mut driver = JoinSet::new();
    driver.spawn(connection);
    let request = HttpRequest::post(PATH)
        .header(header::HOST, authority.as_str())
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::from(serde_json::to_vec(request)?)))?;
    let response = sender
        .send_request(request)
        .await
        .context("提交 HTTPS 设备签发申请")?;
    ensure!(
        response.status() == hyper::StatusCode::OK,
        "HTTPS 设备签发入口返回 HTTP {}",
        response.status()
    );
    let body = Limited::new(response.into_body(), MAX_FRAME)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("HTTPS 设备签发响应超限或不完整"))?
        .to_bytes();
    serde_json::from_slice(&body).map_err(|_| anyhow::anyhow!("HTTPS 设备签发响应格式无效"))
}

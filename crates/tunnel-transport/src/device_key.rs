//! 通过验证服务端证书的 HTTP/3 连接申请设备身份。

use crate::{DialConfig, dialer::Dialer};
use anyhow::{Context, Result, anyhow, ensure};
use bytes::{Buf, BufMut, Bytes};
use http::{Request as HttpRequest, StatusCode, Uri, header, uri::Authority};
use quinn::{
    Connection, Endpoint, TransportConfig,
    crypto::rustls::{HandshakeData, QuicClientConfig},
};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{net::Ipv6Addr, sync::Arc, time::Duration};
use tokio::time::timeout;
use tunnel_protocol::{
    IO_TIMEOUT_SECS, MAX_FRAME,
    device_key::{MAX_REQUEST_BYTES, PATH, Request, Response},
};

const DEFAULT_PORT: u16 = 9650;
const ALPN: &[u8] = b"h3";
const MAX_FIELD_SECTION_SIZE: u64 = 32 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

pub async fn issue(
    endpoint: &str,
    gateway_root: Option<&str>,
    dial: &DialConfig,
    request: &Request,
) -> Result<Response> {
    let authority = endpoint_authority(endpoint)?;
    timeout(
        Duration::from_secs(IO_TIMEOUT_SECS),
        issue_web(&authority, gateway_root, dial, request),
    )
    .await
    .context("HTTP/3 设备签发超时")?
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
    let host = authority_host(&authority);
    if authority.host().starts_with('[') {
        host.parse::<Ipv6Addr>().context(invalid)?;
    }
    ServerName::try_from(host).context(invalid)?;
    if authority.port().is_none() {
        return format!("{authority}:{DEFAULT_PORT}")
            .parse()
            .context(invalid);
    }
    Ok(authority)
}

fn authority_host(authority: &Authority) -> &str {
    authority.host().trim_matches(['[', ']'])
}

async fn issue_web(
    authority: &Authority,
    gateway_root: Option<&str>,
    dial: &DialConfig,
    request: &Request,
) -> Result<Response> {
    ensure!(
        request.device_key.len().saturating_add(request.csr.len()) < MAX_REQUEST_BYTES,
        "设备签发申请过大"
    );
    let body = Bytes::from(serde_json::to_vec(request)?);
    ensure!(body.len() <= MAX_REQUEST_BYTES, "设备签发申请过大");
    let host = authority_host(authority);
    let port = authority.port_u16().context("设备签发入口缺少端口")?;
    let dialer = Dialer::new(dial)?;
    ensure!(
        !dialer.uses_proxy_for(host, port),
        "所选上行代理无法转发 HTTP/3 设备签发所需的 UDP 流量"
    );

    let (_endpoint, quic) = connect(&dialer, host, port, tls_config(gateway_root)?).await?;
    let (mut connection, mut sender) = h3::client::builder()
        .max_field_section_size(MAX_FIELD_SECTION_SIZE)
        .build(h3_quinn::Connection::new(quic))
        .await
        .context("初始化 HTTP/3 设备签发连接")?;
    let uri = Uri::builder()
        .scheme("https")
        .authority(authority.clone())
        .path_and_query(PATH)
        .build()?;
    let request = HttpRequest::post(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json")
        .header(header::CONTENT_LENGTH, body.len().to_string())
        .body(())?;
    // 协议控制流和业务流随当前请求一起结束，避免超时后保留后台任务。
    tokio::select! {
        biased;
        response = receive_response(&mut sender, request, body) => response,
        error = connection.wait_idle() => Err(error).context("HTTP/3 设备签发连接提前结束"),
    }
}

fn tls_config(gateway_root: Option<&str>) -> Result<quinn::ClientConfig> {
    let mut roots = RootCertStore::empty();
    let root = gateway_root.context("设备签发需要网关 CA 证书")?;
    for certificate in tunnel_pki::certificates(root)? {
        roots.add(certificate)?;
    }
    let mut tls = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols.push(ALPN.to_vec());
    tls.resumption = rustls::client::Resumption::disabled();
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    let mut transport = TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(0_u8.into())
        .max_concurrent_uni_streams(8_u8.into())
        .datagram_receive_buffer_size(None);
    config.transport_config(Arc::new(transport));
    Ok(config)
}

async fn connect(
    dialer: &Dialer,
    host: &str,
    port: u16,
    config: quinn::ClientConfig,
) -> Result<(Endpoint, Connection)> {
    let mut failure = anyhow!("设备签发入口无可用地址");
    for address in dialer.resolve(host, port).await? {
        let result = async {
            let local = dialer.bind_address(address);
            let endpoint = Endpoint::client(local)
                .with_context(|| format!("绑定设备签发 UDP 源地址 {local}"))?;
            // 仅在发送签发申请前换地址，等待完整握手并验证服务端证书。
            let connection = timeout(
                HANDSHAKE_TIMEOUT,
                endpoint.connect_with(config.clone(), address, host)?,
            )
            .await
            .context("HTTP/3 握手超时")?
            .context("HTTP/3 握手或服务端证书校验失败")?;
            let handshake = connection
                .handshake_data()
                .and_then(|data| data.downcast::<HandshakeData>().ok())
                .context("HTTP/3 连接缺少握手信息")?;
            ensure!(
                handshake.protocol.as_deref() == Some(ALPN),
                "入口未协商 HTTP/3"
            );
            Ok((endpoint, connection))
        }
        .await;
        match result {
            Ok(peer) => return Ok(peer),
            Err(error) => failure = error,
        }
    }
    Err(failure).context("连接 HTTP/3 设备签发入口")
}

async fn receive_response(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    request: HttpRequest<()>,
    body: Bytes,
) -> Result<Response> {
    let mut stream = sender
        .send_request(request)
        .await
        .context("提交 HTTP/3 设备签发请求头")?;
    stream.send_data(body).await.context("发送设备签发申请")?;
    stream.finish().await.context("结束设备签发申请")?;

    let mut response = stream.recv_response().await.context("读取设备签发响应")?;
    while response.status().is_informational() {
        response = stream.recv_response().await.context("读取设备签发响应")?;
    }
    ensure!(
        response.status() == StatusCode::OK,
        "HTTP/3 设备签发入口返回 HTTP {}",
        response.status()
    );
    let length = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .map(|value| Ok::<_, anyhow::Error>(value.to_str()?.parse::<usize>()?))
        .transpose()
        .context("设备签发响应长度无效")?;
    ensure!(
        length.is_none_or(|length| length <= MAX_FRAME),
        "设备签发响应过大"
    );

    let mut body = Vec::new();
    while let Some(chunk) = stream.recv_data().await.context("读取设备签发响应正文")? {
        ensure!(
            chunk.remaining() <= MAX_FRAME - body.len(),
            "设备签发响应过大"
        );
        body.put(chunk);
    }
    stream
        .recv_trailers()
        .await
        .context("读取设备签发响应尾部")?;
    ensure!(
        length.is_none_or(|length| body.len() == length),
        "设备签发响应不完整"
    );
    serde_json::from_slice(&body).map_err(|_| anyhow!("设备签发响应格式无效"))
}

//! 通过验证服务端证书的 HTTP/3 连接申请设备身份。

use crate::{DialConfig, dialer::Dialer};
use anyhow::{Context, Result, anyhow, ensure};
use bytes::{Buf, BufMut, Bytes};
use futures_util::stream::{FuturesUnordered, StreamExt};
use http::{HeaderMap, Request as HttpRequest, StatusCode, Uri, header, uri::Authority};
use quinn::{
    Connection, Endpoint, TransportConfig,
    crypto::rustls::{HandshakeData, QuicClientConfig},
};
use rustls::pki_types::ServerName;
use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::time::timeout;
use tunnel_protocol::{
    IO_TIMEOUT_SECS, MAX_FRAME,
    device_key::{MAX_REQUEST_BYTES, PATH, Request, Response},
};

mod retry;

pub use retry::is_retryable_enrollment_error;
use retry::{RetryableEnrollment, classify_io_error, connected_error};

const DEFAULT_PORT: u16 = 9650;
const ALPN: &[u8] = b"h3";
const MAX_FIELD_SECTION_SIZE: u64 = 32 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const ADDRESS_FALLBACK_DELAY: Duration = Duration::from_millis(250);
const MAX_PARALLEL_HANDSHAKES: usize = 2;

/// 使用校验过的 HTTPS 地址申请证书或传输口令，临时 I/O 故障可重试。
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
    .context("HTTP/3 设备签发超时")
    .context(RetryableEnrollment)?
    .map_err(classify_io_error)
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
        .build(h3_quinn::Connection::new(quic.clone()))
        .await
        .context("初始化 HTTP/3 设备签发连接")
        .map_err(|error| connected_error(error, &quic))?;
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
    .map_err(|error| connected_error(error, &quic))
}

fn tls_config(gateway_root: Option<&str>) -> Result<quinn::ClientConfig> {
    let root = gateway_root.context("设备签发需要网关 CA 证书")?;
    let mut tls = tunnel_pki::client_tls(root, None)?;
    tls.alpn_protocols.push(ALPN.to_vec());
    let crypto = QuicClientConfig::with_initial(Arc::new(tls), tunnel_pki::quic_initial_suite())?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = TransportConfig::default();
    transport
        .crypto_buffer_size(tunnel_pki::QUIC_CRYPTO_BUFFER_BYTES)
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
    let mut addresses = match dialer.resolve(host, port).await {
        // 固定地址与源地址族不匹配需要更正配置。DNS 记录和解析服务可以自行恢复。
        Err(error) if host.parse::<IpAddr>().is_err() => {
            return Err(error.context(RetryableEnrollment));
        }
        result => result?,
    };
    let preferred_family_is_ipv4 = addresses[0].is_ipv4();
    if let Some(other_family) = addresses
        .iter()
        .position(|address| address.is_ipv4() != preferred_family_is_ipv4)
    {
        addresses[1..=other_family].rotate_right(1);
    }
    let mut addresses = addresses.into_iter();
    let mut handshakes = FuturesUnordered::new();
    if let Some(address) = addresses.next() {
        handshakes.push(connect_address(dialer, host, &config, address));
    }
    let mut failure = None;
    while !handshakes.is_empty() {
        // 给首选地址一个握手窗口，避免某个地址不可达时耗尽请求预算。
        let result = if handshakes.len() < MAX_PARALLEL_HANDSHAKES && addresses.len() > 0 {
            match timeout(ADDRESS_FALLBACK_DELAY, handshakes.next()).await {
                Ok(result) => result,
                Err(_) => {
                    if let Some(address) = addresses.next() {
                        handshakes.push(connect_address(dialer, host, &config, address));
                    }
                    continue;
                }
            }
        } else {
            handshakes.next().await
        };
        match result {
            Some(Ok(peer)) => return Ok(peer),
            Some(Err(error)) => {
                // 备用地址的超时不覆盖已经收到的证书或协议错误。
                let timed_out = error.is::<tokio::time::error::Elapsed>()
                    || matches!(
                        error.downcast_ref::<quinn::ConnectionError>(),
                        Some(quinn::ConnectionError::TimedOut)
                    );
                if failure.is_none() || !timed_out {
                    failure = Some(error);
                }
            }
            None => break,
        }
        if let Some(address) = addresses.next() {
            handshakes.push(connect_address(dialer, host, &config, address));
        }
    }
    Err(failure.unwrap_or_else(|| anyhow!("设备签发入口无可用地址")))
        .context("连接 HTTP/3 设备签发入口")
}

async fn connect_address(
    dialer: &Dialer,
    host: &str,
    config: &quinn::ClientConfig,
    address: SocketAddr,
) -> Result<(Endpoint, Connection)> {
    let local = dialer.bind_address(address);
    let endpoint =
        Endpoint::client(local).with_context(|| format!("绑定设备签发 UDP 源地址 {local}"))?;
    // 候选地址只建立握手，胜出的连接才发送签发申请。
    let connection = timeout(
        HANDSHAKE_TIMEOUT,
        endpoint.connect_with(config.clone(), address, host)?,
    )
    .await
    .with_context(|| format!("HTTP/3 地址 {address} 握手超时"))?
    .with_context(|| format!("HTTP/3 地址 {address} 握手或服务端证书校验失败"))?;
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
    let status = response.status();
    if status != StatusCode::OK {
        let error = anyhow!("HTTP/3 设备签发入口返回 HTTP {status}");
        if matches!(
            status,
            StatusCode::REQUEST_TIMEOUT
                | StatusCode::TOO_MANY_REQUESTS
                | StatusCode::INTERNAL_SERVER_ERROR
                | StatusCode::BAD_GATEWAY
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::GATEWAY_TIMEOUT
        ) {
            return Err(error.context(RetryableEnrollment));
        }
        return Err(error);
    }
    let length = response_length(response.headers())?;

    let limit = length.unwrap_or(MAX_FRAME);
    let mut body = Vec::with_capacity(length.unwrap_or_default());
    while let Some(chunk) = stream.recv_data().await.context("读取设备签发响应正文")? {
        ensure!(
            chunk.remaining() <= limit - body.len(),
            "设备签发响应过大或超出声明长度"
        );
        body.put(chunk);
    }
    ensure!(
        length.is_none_or(|length| body.len() == length),
        "设备签发响应不完整"
    );
    let response = serde_json::from_slice(&body).map_err(|_| anyhow!("设备签发响应格式无效"))?;
    stream
        .recv_trailers()
        .await
        .context("读取设备签发响应尾部")?;
    Ok(response)
}

fn response_length(headers: &HeaderMap) -> Result<Option<usize>> {
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(length) = lengths.next() else {
        return Ok(None);
    };
    ensure!(
        lengths.next().is_none()
            && !length.as_bytes().is_empty()
            && length.as_bytes().iter().all(u8::is_ascii_digit),
        "设备签发响应长度无效"
    );
    let length = length
        .to_str()?
        .parse::<usize>()
        .context("设备签发响应长度无效")?;
    ensure!(length <= MAX_FRAME, "设备签发响应过大");
    Ok(Some(length))
}

//! DNS TXT 解析器传输协议实现。

use super::{build_query, parse_txt_response};
use anyhow::{Result, anyhow, bail, ensure};
use rustls::pki_types::ServerName;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use tokio_rustls::TlsConnector;

const QUERY_TIMEOUT: Duration = Duration::from_secs(3);

/// 受控的 DNS 解析器传输协议。
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ResolverEndpoint {
    Udp { host: String, port: u16 },
    Tcp { host: String, port: u16 },
    Tls { host: String, port: u16 },
    Https { url: String },
    Quic { host: String, port: u16 },
}

pub(crate) fn resolver_endpoints(values: &[String]) -> Result<Vec<ResolverEndpoint>> {
    let values = if values.is_empty() {
        [
            "1.1.1.1:53",
            "8.8.8.8:53",
            "223.5.5.5:53",
            "119.29.29.29:53",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    } else {
        values.to_owned()
    };
    values.into_iter().map(parse_resolver).collect()
}

fn parse_resolver(value: String) -> Result<ResolverEndpoint> {
    if !value.contains("://") {
        let socket = if let Ok(socket) = value.parse::<SocketAddr>() {
            socket
        } else {
            let address = value
                .parse::<std::net::Ipv4Addr>()
                .map_err(|_| anyhow!("DNS 解析器地址无效"))?;
            SocketAddr::from((address, 53))
        };
        ensure!(socket.port() != 0, "DNS 解析器端口无效");
        ensure!(socket.ip().is_ipv4(), "DNS 解析器仅支持 IPv4 直连地址");
        return Ok(ResolverEndpoint::Udp {
            host: socket.ip().to_string(),
            port: socket.port(),
        });
    }
    let url = url::Url::parse(&value).map_err(|_| anyhow!("DNS 解析器 URL 无效"))?;
    let scheme = url.scheme().to_ascii_lowercase();
    match scheme.as_str() {
        "https" | "doh" => {
            ensure!(url.host_str().is_some(), "DoH 解析器缺少主机名");
            let url = if scheme == "doh" {
                format!("https://{}", value.trim_start_matches("doh://"))
            } else {
                value
            };
            Ok(ResolverEndpoint::Https { url })
        }
        "udp" | "tcp" | "tls" | "dot" | "quic" | "doq" => {
            let host = url
                .host_str()
                .ok_or_else(|| anyhow!("DNS 解析器缺少主机名"))?
                .to_owned();
            let port = url.port().unwrap_or(match scheme.as_str() {
                "tls" | "dot" | "quic" | "doq" => 853,
                _ => 53,
            });
            ensure!(port != 0, "DNS 解析器端口无效");
            ensure!(
                url.path() == "/" || url.path().is_empty(),
                "DNS 解析器路径无效"
            );
            ensure!(
                url.query().is_none() && url.fragment().is_none(),
                "DNS 解析器参数无效"
            );
            let endpoint = match scheme.as_str() {
                "udp" => ResolverEndpoint::Udp { host, port },
                "tcp" => ResolverEndpoint::Tcp { host, port },
                "tls" | "dot" => ResolverEndpoint::Tls { host, port },
                _ => ResolverEndpoint::Quic { host, port },
            };
            Ok(endpoint)
        }
        _ => bail!("不支持的 DNS 解析器协议"),
    }
}

pub(crate) async fn query_txt(
    endpoint: &ResolverEndpoint,
    name: &str,
    expected: &str,
    proxy: Option<&tunnel_management::AcmeProxy>,
) -> Result<bool> {
    timeout(
        QUERY_TIMEOUT,
        query_txt_inner(endpoint, name, expected, proxy),
    )
    .await
    .map_err(|_| anyhow!("DNS 查询超时"))?
}

async fn query_txt_inner(
    endpoint: &ResolverEndpoint,
    name: &str,
    expected: &str,
    proxy: Option<&tunnel_management::AcmeProxy>,
) -> Result<bool> {
    let id = super::next_query_id();
    let packet = build_query(id, name)?;
    match endpoint {
        ResolverEndpoint::Udp { host, port } => {
            let peer = resolve_socket(host, *port).await?;
            let bind_address = if peer.is_ipv4() {
                SocketAddr::from(([0, 0, 0, 0], 0))
            } else {
                SocketAddr::from(([0_u16; 8], 0))
            };
            let socket = UdpSocket::bind(bind_address).await?;
            socket.send_to(&packet, peer).await?;
            let mut response = [0_u8; 4096];
            let (length, _) = socket.recv_from(&mut response).await?;
            parse_txt_response(&response[..length], id, expected)
        }
        ResolverEndpoint::Tcp { host, port } => {
            let stream = TcpStream::connect(resolve_socket(host, *port).await?).await?;
            query_stream(stream, &packet, id, expected).await
        }
        ResolverEndpoint::Tls { host, port } => {
            let stream = TcpStream::connect(resolve_socket(host, *port).await?).await?;
            let connector = TlsConnector::from(Arc::new(tls_config()?));
            let server_name =
                ServerName::try_from(host.clone()).map_err(|_| anyhow!("DoT 服务器名称无效"))?;
            let stream = connector.connect(server_name, stream).await?;
            query_stream(stream, &packet, id, expected).await
        }
        ResolverEndpoint::Https { url } => query_doh(url, &packet, id, expected, proxy).await,
        ResolverEndpoint::Quic { host, port } => {
            query_doq(host, *port, &packet, id, expected).await
        }
    }
}

async fn resolve_socket(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(address, port));
    }
    let mut addresses = tokio::net::lookup_host((host, port)).await?;
    addresses
        .find(|address| address.ip().is_ipv4())
        .or_else(|| addresses.next())
        .ok_or_else(|| anyhow!("DNS 解析器地址无法解析"))
}

async fn query_stream<S>(mut stream: S, packet: &[u8], id: u16, expected: &str) -> Result<bool>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    ensure!(packet.len() <= u16::MAX as usize, "DNS 请求过大");
    stream.write_u16(packet.len() as u16).await?;
    stream.write_all(packet).await?;
    stream.flush().await?;
    let length = stream.read_u16().await? as usize;
    ensure!((12..=65535).contains(&length), "DNS 响应长度无效");
    let mut response = vec![0_u8; length];
    stream.read_exact(&mut response).await?;
    parse_txt_response(&response, id, expected)
}

fn tls_config() -> Result<rustls::ClientConfig> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth()
    .pipe(Ok)
}

async fn query_doh(
    endpoint: &str,
    packet: &[u8],
    id: u16,
    expected: &str,
    proxy: Option<&tunnel_management::AcmeProxy>,
) -> Result<bool> {
    let mut builder = reqwest::Client::builder()
        .use_rustls_tls()
        .connect_timeout(QUERY_TIMEOUT)
        .timeout(QUERY_TIMEOUT)
        .no_proxy();
    if let Some(proxy) = proxy {
        builder = builder.proxy(reqwest::Proxy::all(proxy_url(proxy)?)?);
    }
    let response = builder
        .build()?
        .post(endpoint)
        .header(reqwest::header::CONTENT_TYPE, "application/dns-message")
        .header(reqwest::header::ACCEPT, "application/dns-message")
        .body(packet.to_vec())
        .send()
        .await?;
    ensure!(response.status().is_success(), "DoH 查询返回失败状态");
    let body = response.bytes().await?;
    parse_txt_response(&body, id, expected)
}

fn proxy_url(proxy: &tunnel_management::AcmeProxy) -> Result<String> {
    let host = if proxy.host.contains(':') && !proxy.host.starts_with('[') {
        format!("[{}]", proxy.host)
    } else {
        proxy.host.clone()
    };
    let mut endpoint = url::Url::parse(&format!("{}://{}:{}", proxy.protocol, host, proxy.port))?;
    if let Some(username) = &proxy.username {
        endpoint
            .set_username(username)
            .map_err(|_| anyhow!("代理用户名无效"))?;
    }
    if let Some(password) = &proxy.password {
        endpoint
            .set_password(Some(password))
            .map_err(|_| anyhow!("代理密码无效"))?;
    }
    Ok(endpoint.to_string())
}

async fn query_doq(host: &str, port: u16, packet: &[u8], id: u16, expected: &str) -> Result<bool> {
    let remote = resolve_socket(host, port).await?;
    let mut crypto = tls_config()?;
    crypto.alpn_protocols = vec![b"doq".to_vec()];
    let config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?,
    ));
    let mut endpoint =
        quinn::Endpoint::client((IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0).into())?;
    endpoint.set_default_client_config(config);
    let connection = endpoint.connect(remote, host)?.await?;
    let (mut send, mut recv) = connection.open_bi().await?;
    ensure!(packet.len() <= u16::MAX as usize, "DNS 请求过大");
    send.write_u16(packet.len() as u16).await?;
    send.write_all(packet).await?;
    send.finish()?;
    let length = recv.read_u16().await? as usize;
    ensure!((12..=65535).contains(&length), "DNS 响应长度无效");
    let mut response = vec![0_u8; length];
    recv.read_exact(&mut response).await?;
    parse_txt_response(&response, id, expected)
}

trait Pipe: Sized {
    fn pipe<T>(self, function: impl FnOnce(Self) -> T) -> T {
        function(self)
    }
}
impl<T> Pipe for T {}

#[cfg(test)]
mod tests {
    use super::{ResolverEndpoint, resolver_endpoints};

    #[test]
    fn supports_legacy_and_scheme_resolvers() {
        let endpoints = resolver_endpoints(&[
            "1.1.1.1:53".into(),
            "tcp://8.8.8.8:53".into(),
            "tls://dns.google:853".into(),
            "https://cloudflare-dns.com/dns-query".into(),
            "quic://dns.google:853".into(),
        ])
        .expect("解析器配置应有效");
        assert!(matches!(endpoints[0], ResolverEndpoint::Udp { .. }));
        assert!(matches!(endpoints[1], ResolverEndpoint::Tcp { .. }));
        assert!(matches!(endpoints[2], ResolverEndpoint::Tls { .. }));
        assert!(matches!(endpoints[3], ResolverEndpoint::Https { .. }));
        assert!(matches!(endpoints[4], ResolverEndpoint::Quic { .. }));
    }
}

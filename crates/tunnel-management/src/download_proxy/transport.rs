//! 建立受限的直连或代理 HTTPS 会话，逐跳校验目标并限制响应大小

use super::model::Protocol;
use super::store::Endpoint;
use anyhow::{Context, Result, anyhow, bail, ensure};
use data_encoding::BASE64;
use http_body_util::{BodyExt, Empty};
use hyper::{Request, StatusCode, body::Bytes, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, lookup_host};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use url::{Position, Url};
use zeroize::Zeroizing;

mod socks;

const MAX_REDIRECTS: usize = 5;
const MAX_ADDRESSES: usize = 16;
const MAX_HEADER_BYTES: usize = 32 * 1024;
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const EXIT_IP_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";

static TLS: LazyLock<TlsConnector> = LazyLock::new(|| {
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("默认 TLS 协议版本无效")
    .with_root_certificates(RootCertStore::from_iter(
        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
    ))
    .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
});

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
type Wire = Box<dyn Stream>;

enum Fetch {
    Body(Vec<u8>),
    Redirect(Url),
}

enum Target<'a> {
    Address(SocketAddr),
    OfficialHost(&'a str),
}

/// 请求提前返回或取消时一并关闭 Hyper 连接驱动
struct Driver(JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) async fn get(url: &str, endpoint: Option<&Endpoint>, maximum: usize) -> Result<Vec<u8>> {
    let mut url = Url::parse(url).map_err(|_| anyhow!("GeoX 下载地址无效"))?;
    for _ in 0..=MAX_REDIRECTS {
        match request(&url, endpoint, Some(maximum)).await? {
            Fetch::Body(bytes) => return Ok(bytes),
            Fetch::Redirect(next) => url = next,
        }
    }
    bail!("GeoX 下载重定向次数超过限制")
}

pub(super) async fn check(url: &str, endpoint: &Endpoint) -> Result<()> {
    let mut url = Url::parse(url).context("代理检测目标无效")?;
    for _ in 0..=MAX_REDIRECTS {
        ensure!(is_builtin_source(&url), "代理检测重定向地址不受支持");
        match request(&url, Some(endpoint), None).await? {
            Fetch::Body(_) => return Ok(()),
            Fetch::Redirect(next) => url = next,
        }
    }
    bail!("代理检测重定向次数超过限制")
}

pub(super) async fn exit_ip(endpoint: &Endpoint) -> Result<IpAddr> {
    let url = Url::parse(EXIT_IP_URL)?;
    let Fetch::Body(bytes) = request(&url, Some(endpoint), Some(2048)).await? else {
        bail!("出口 IP 查询返回了重定向");
    };
    let address = std::str::from_utf8(&bytes)?
        .lines()
        .find_map(|line| line.strip_prefix("ip="))
        .context("出口 IP 查询缺少地址")?
        .parse()?;
    ensure!(public_ip(address), "出口 IP 查询未返回公网地址");
    Ok(address)
}

fn is_builtin_source(url: &Url) -> bool {
    url.port_or_known_default() == Some(443) && url.host_str().is_some_and(is_builtin_host)
}

fn is_builtin_host(host: &str) -> bool {
    matches!(
        host,
        "github.com" | "objects.githubusercontent.com" | "release-assets.githubusercontent.com"
    )
}

async fn request(url: &Url, endpoint: Option<&Endpoint>, maximum: Option<usize>) -> Result<Fetch> {
    ensure!(
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.as_str().len() <= 8192,
        "GeoX 下载地址须使用不含认证信息的 HTTPS"
    );
    let host = url.host_str().context("GeoX 下载地址缺少主机")?;
    let host = host.trim_matches(['[', ']']);
    let port = url.port_or_known_default().context("GeoX 下载端口无效")?;
    ensure!(port != 0, "GeoX 下载端口无效");
    let stream = if let Some(endpoint) = endpoint {
        connect_via_proxy(endpoint, url, host, port).await?
    } else {
        let targets = public_targets(host, port).await?;
        Box::new(connect(&targets).await?) as Wire
    };
    let tls = secure(host, stream)
        .await
        .context("下载站点 TLS 验证失败")?;
    let request = Request::builder()
        .method(if maximum.is_some() { "GET" } else { "HEAD" })
        .uri(&url[Position::BeforePath..])
        .header(
            header::HOST,
            &url[Position::BeforeHost..Position::AfterPort],
        )
        .header(header::USER_AGENT, "Tunnel GeoX")
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())?;
    let mut builder = http1::Builder::new();
    let (mut sender, connection) = builder
        .max_buf_size(MAX_HEADER_BYTES)
        .handshake(TokioIo::new(tls))
        .await?;
    let _driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let mut response = sender.send_request(request).await?;
    let status = response.status();
    if matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT,
    ) {
        let location = response
            .headers()
            .get(header::LOCATION)
            .context("下载站点未提供重定向地址")?
            .to_str()?;
        return Ok(Fetch::Redirect(
            url.join(location).map_err(|_| anyhow!("重定向地址无效"))?,
        ));
    }
    let Some(maximum) = maximum else {
        ensure!(status.is_success(), "检测站点未返回成功状态");
        return Ok(Fetch::Body(Vec::new()));
    };
    ensure!(status == StatusCode::OK, "下载站点未返回完整文件");
    ensure!(
        response
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_none_or(|value| value == "identity"),
        "下载文件使用了不支持的 HTTP 压缩"
    );
    if let Some(length) = response.headers().get(header::CONTENT_LENGTH) {
        ensure!(
            length.to_str()?.parse::<usize>()? <= maximum,
            "GeoX 文件超过大小上限"
        );
    }
    let mut bytes = Vec::new();
    while let Some(frame) = response.body_mut().frame().await {
        if let Ok(data) = frame?.into_data() {
            ensure!(
                data.len() <= maximum.saturating_sub(bytes.len()),
                "GeoX 文件超过大小上限"
            );
            bytes.extend_from_slice(&data);
        }
    }
    Ok(Fetch::Body(bytes))
}

async fn connect_via_proxy(endpoint: &Endpoint, url: &Url, host: &str, port: u16) -> Result<Wire> {
    // 固定官方站点可由代理解析域名，自定义地址始终固定为已校验的公网 IP。
    if endpoint.row.config.protocol != Protocol::Socks5
        && (is_builtin_source(url) || url.as_str() == EXIT_IP_URL)
    {
        return timeout(DIAL_TIMEOUT, proxied(endpoint, Target::OfficialHost(host))).await?;
    }
    for target in public_targets(host, port).await? {
        if let Ok(Ok(wire)) =
            timeout(DIAL_TIMEOUT, proxied(endpoint, Target::Address(target))).await
        {
            return Ok(wire);
        }
    }
    bail!("无法通过该代理连接下载目标")
}

async fn proxied(endpoint: &Endpoint, target: Target<'_>) -> Result<Wire> {
    let config = &endpoint.row.config;
    let proxy_socket = TcpStream::connect((config.host.as_str(), config.port)).await?;
    let mut stream: Wire = match config.protocol {
        Protocol::Https => Box::new(secure(&config.host, proxy_socket).await?),
        _ => Box::new(proxy_socket),
    };
    let username = config.username.as_deref();
    let password = endpoint
        .password
        .as_ref()
        .map(|value| value.as_str())
        .unwrap_or("");
    match config.protocol {
        Protocol::Http | Protocol::Https => http_connect(stream, target, username, password).await,
        Protocol::Socks5 | Protocol::Socks5h => {
            socks::connect(&mut stream, target, username, password).await?;
            Ok(stream)
        }
    }
}

async fn http_connect(
    stream: Wire,
    target: Target<'_>,
    username: Option<&str>,
    password: &str,
) -> Result<Wire> {
    let authority = match target {
        Target::Address(address) => address.to_string(),
        Target::OfficialHost(host) => format!("{host}:443"),
    };
    let mut request = Request::builder()
        .method("CONNECT")
        .uri(authority.as_str())
        .header(header::HOST, &authority);
    if let Some(username) = username {
        let credentials = Zeroizing::new(format!("{username}:{password}"));
        let encoded = Zeroizing::new(BASE64.encode(credentials.as_bytes()));
        let encoded = encoded.as_str();
        let header_text = Zeroizing::new(format!("Basic {encoded}"));
        let mut header_value = header::HeaderValue::from_str(&header_text)?;
        header_value.set_sensitive(true);
        request = request.header(header::PROXY_AUTHORIZATION, header_value);
    }
    let (mut sender, connection) = http1::Builder::new()
        .max_buf_size(MAX_HEADER_BYTES)
        .handshake(TokioIo::new(stream))
        .await?;
    let driver = Driver(tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    }));
    let response = sender
        .send_request(request.body(Empty::<Bytes>::new())?)
        .await?;
    ensure!(response.status().is_success(), "代理未建立连接");
    let upgraded = hyper::upgrade::on(response).await?;
    drop(driver);
    Ok(Box::new(TokioIo::new(upgraded)))
}

async fn secure<T: Stream + 'static>(host: &str, stream: T) -> Result<Wire> {
    let hostname = ServerName::try_from(host.to_owned()).map_err(|_| anyhow!("TLS 主机名无效"))?;
    Ok(Box::new(
        timeout(DIAL_TIMEOUT, TLS.connect(hostname, stream)).await??,
    ))
}

/// 只返回已校验的公网套接字地址，后续连接使用该结果以避免二次解析
async fn public_targets(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let mut addresses = Vec::new();
    for address in timeout(DIAL_TIMEOUT, lookup_host((host, port))).await?? {
        ensure!(public_ip(address.ip()), "GeoX 下载地址解析到了非公网地址");
        if !addresses.contains(&address) {
            ensure!(addresses.len() < MAX_ADDRESSES, "下载站点解析结果超过限制");
            addresses.push(address);
        }
    }
    ensure!(!addresses.is_empty(), "下载站点没有可用地址");
    Ok(addresses)
}

async fn connect(targets: &[SocketAddr]) -> Result<TcpStream> {
    for target in targets {
        if let Ok(Ok(stream)) = timeout(DIAL_TIMEOUT, TcpStream::connect(target)).await {
            return Ok(stream);
        }
    }
    bail!("无法连接下载目标")
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => {
            let [a, b, c, _] = address.octets();
            !address.is_private()
                && !address.is_loopback()
                && !address.is_link_local()
                && !address.is_documentation()
                && !address.is_multicast()
                && a != 0
                && a < 240
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 192 && b == 0 && c == 0)
                && !(a == 192 && b == 88 && c == 99)
                && !(a == 198 && (18..=19).contains(&b))
        }
        IpAddr::V6(address) => {
            let [a, b, ..] = address.segments();
            // 仅允许公网全局地址，拒绝映射、转换、文档与特殊用途网段。
            (0x2000..=0x3fff).contains(&a)
                && a != 0x2002
                && !(a == 0x2001 && (b <= 0x01ff || b == 0x0db8))
                && a != 0x3fff
        }
    }
}

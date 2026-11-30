//! 显式 HTTP CONNECT 和 SOCKS5 代理只转接原生入口的 TCP 连接

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Deserializer, de};
use std::{fmt, net::IpAddr, str::FromStr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use url::Url;

const MAX_URL_BYTES: usize = 2048;
const MAX_CONNECT_RESPONSE: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scheme {
    Http,
    Socks5,
}

/// 已校验的上行代理地址，调试输出不携带认证信息
#[derive(Clone, PartialEq, Eq)]
pub struct UpstreamProxy {
    scheme: Scheme,
    host: String,
    port: u16,
    credentials: Option<Credentials>,
}

#[derive(Clone, PartialEq, Eq)]
struct Credentials {
    username: String,
    password: String,
}

impl fmt::Debug for UpstreamProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamProxy")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl FromStr for UpstreamProxy {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        ensure!(
            value.len() <= MAX_URL_BYTES
                && !value.chars().any(|c| c.is_whitespace() || c.is_control())
                && !value.contains('\\'),
            "上行代理 URL 无效"
        );
        let (scheme, rest) = value.split_once("://").context("上行代理 URL 缺少协议")?;
        let scheme = match scheme {
            "http" => Scheme::Http,
            "socks5" => Scheme::Socks5,
            _ => bail!("上行代理 URL 仅支持 http:// 或 socks5://"),
        };
        ensure!(
            !rest.trim_end_matches('/').contains('/') && !rest.ends_with("//"),
            "上行代理 URL 不接受路径"
        );
        let url = Url::parse(value).context("上行代理 URL 无效")?;
        ensure!(
            url.query().is_none() && url.fragment().is_none(),
            "上行代理 URL 不接受查询参数或片段"
        );
        let host = url.host_str().context("上行代理 URL 缺少主机")?;
        let host = host.trim_matches(['[', ']']);
        ensure!(
            host.parse::<IpAddr>().is_ok()
                || (!host.is_empty()
                    && host.len() <= 253
                    && host
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))),
            "上行代理主机格式无效"
        );
        let port = url.port().unwrap_or(match scheme {
            Scheme::Http => 80,
            Scheme::Socks5 => 1080,
        });
        ensure!(port != 0, "上行代理端口不能为零");
        let credentials = if let Some(raw_password) = url.password() {
            let username = credential(url.username())?;
            let password = credential(raw_password)?;
            ensure!(!username.contains(':'), "上行代理用户名不能包含冒号");
            Some(Credentials { username, password })
        } else {
            ensure!(
                url.username().is_empty() && !rest.contains('@'),
                "上行代理须同时提供用户名和密码"
            );
            None
        };
        Ok(Self {
            scheme,
            host: host.to_owned(),
            port,
            credentials,
        })
    }
}

impl<'de> Deserialize<'de> for UpstreamProxy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let url = String::deserialize(deserializer)?;
        url.parse().map_err(de::Error::custom)
    }
}

fn credential(encoded: &str) -> Result<String> {
    let value = percent_decode_str(encoded)
        .decode_utf8()
        .context("上行代理认证信息不是 UTF-8")?;
    ensure!(
        (1..=255).contains(&value.len()) && !value.chars().any(char::is_control),
        "上行代理认证字段必须包含 1 至 255 字节且不能含控制字符"
    );
    Ok(value.into_owned())
}

impl UpstreamProxy {
    pub fn has_credentials(&self) -> bool {
        self.credentials.is_some()
    }

    pub(super) fn host(&self) -> &str {
        &self.host
    }

    pub(super) fn port(&self) -> u16 {
        self.port
    }

    pub(super) async fn connect(&self, tcp: &mut TcpStream, host: &str, port: u16) -> Result<()> {
        match self.scheme {
            Scheme::Http => self
                .connect_http(tcp, host, port)
                .await
                .context("建立 HTTP CONNECT 代理隧道"),
            Scheme::Socks5 => self
                .connect_socks(tcp, host, port)
                .await
                .context("建立 SOCKS5 代理隧道"),
        }
    }

    async fn connect_http(&self, tcp: &mut TcpStream, host: &str, port: u16) -> Result<()> {
        let authority = if host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(auth) = &self.credentials {
            use std::fmt::Write as _;
            let basic = STANDARD.encode(format!("{}:{}", auth.username, auth.password));
            write!(request, "Proxy-Authorization: Basic {basic}\r\n")?;
        }
        request.push_str("\r\n");
        tcp.write_all(request.as_bytes()).await?;

        let mut buffer = [0_u8; MAX_CONNECT_RESPONSE];
        let mut used = 0;
        loop {
            ensure!(used < buffer.len(), "HTTP 代理响应头超过 8 KiB");
            let count = tcp.read(&mut buffer[used..]).await?;
            ensure!(count > 0, "HTTP 代理在返回完整响应前关闭");
            let scan = used.saturating_sub(3);
            used += count;
            if !buffer[scan..used]
                .windows(4)
                .any(|window| window == b"\r\n\r\n")
            {
                continue;
            }
            let mut headers = [httparse::EMPTY_HEADER; 32];
            let mut response = httparse::Response::new(&mut headers);
            let end = match response
                .parse(&buffer[..used])
                .context("HTTP 代理响应格式无效")?
            {
                httparse::Status::Complete(end) => end,
                httparse::Status::Partial => bail!("HTTP 代理未返回完整响应"),
            };
            let status = response.code.context("HTTP 代理未返回状态码")?;
            ensure!(
                (200..300).contains(&status),
                "HTTP 代理拒绝连接，状态码 {status}"
            );
            // TLS 由客户端先发出握手数据。响应后抢先出现的字节不是合法的入口数据。
            ensure!(end == used, "HTTP 代理在 TLS 握手前发送了额外数据");
            return Ok(());
        }
    }

    async fn connect_socks(&self, tcp: &mut TcpStream, host: &str, port: u16) -> Result<()> {
        let method = if self.credentials.is_some() { 2 } else { 0 };
        tcp.write_all(&[5, 1, method]).await?;
        let mut reply = [0; 2];
        tcp.read_exact(&mut reply).await?;
        ensure!(reply == [5, method], "SOCKS5 代理未选择要求的认证方式");
        if let Some(auth) = &self.credentials {
            let mut request = Vec::with_capacity(3 + auth.username.len() + auth.password.len());
            request.extend([1, auth.username.len() as u8]);
            request.extend_from_slice(auth.username.as_bytes());
            request.push(auth.password.len() as u8);
            request.extend_from_slice(auth.password.as_bytes());
            tcp.write_all(&request).await?;
            tcp.read_exact(&mut reply).await?;
            ensure!(reply == [1, 0], "SOCKS5 代理拒绝用户名和密码");
        }

        let mut request = Vec::with_capacity(7 + host.len().max(16));
        request.extend([5, 1, 0]);
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                request.push(1);
                request.extend(ip.octets());
            }
            Ok(IpAddr::V6(ip)) => {
                request.push(4);
                request.extend(ip.octets());
            }
            Err(_) => {
                ensure!((1..=255).contains(&host.len()), "SOCKS5 目标域名长度不合法");
                request.extend([3, host.len() as u8]);
                request.extend_from_slice(host.as_bytes());
            }
        }
        request.extend(port.to_be_bytes());
        tcp.write_all(&request).await?;

        let mut reply = [0; 4];
        tcp.read_exact(&mut reply).await?;
        ensure!(reply[0] == 5 && reply[2] == 0, "SOCKS5 代理响应格式无效");
        ensure!(reply[1] == 0, "SOCKS5 代理拒绝连接，状态码 {}", reply[1]);
        let address_bytes = match reply[3] {
            1 => 4,
            3 => usize::from(tcp.read_u8().await?),
            4 => 16,
            _ => bail!("SOCKS5 代理响应地址类型无效"),
        };
        ensure!(address_bytes != 0, "SOCKS5 代理返回空域名");
        let mut bound = [0_u8; 257];
        tcp.read_exact(&mut bound[..address_bytes + 2]).await?;
        Ok(())
    }
}

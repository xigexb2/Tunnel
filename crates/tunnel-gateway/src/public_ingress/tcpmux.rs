//! TCPMUX 入口使用 CONNECT 目标和代理用户名选择已注册的转发路由

use std::{io, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_tungstenite::tungstenite::http::uri::Authority;
use tunnel_storage::{PublicKind, SecurityProtocol};
use tunnel_transport::tune_tcp;

use super::{IngressPeer, PublicIngress, basic};
use crate::server_hooks::AccessRejection;

const MAX_HEAD_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_CONNECTIONS: usize = 512;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

const OK: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const METHOD_NOT_ALLOWED: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const UNAUTHORIZED: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"TCPMUX\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const REQUEST_TIMEOUT: &[u8] =
    b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const HEAD_TOO_LARGE: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const FORBIDDEN: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const UNAVAILABLE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

pub(super) async fn run(listener: TcpListener, routing: Arc<PublicIngress>) -> Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((mut tcp, peer)) => {
                    let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                    let routing = routing.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        if let Err(error) = async {
                            let actual_local_port = tcp.local_addr()?.port();
                            let (source, destination) = routing.trusted_proxies.connection_addresses(&mut tcp, peer).await?;
                            let peer = IngressPeer { source, destination, actual_local_port, protocol: SecurityProtocol::Tcpmux, web: None };
                            connect(tcp, peer, &routing).await
                        }.await {
                            tracing::debug!(%error, "TCPMUX 连接已结束");
                        }
                    });
                }
                Err(error) => {
                    tracing::warn!(%error, "TCPMUX 入口接收连接失败");
                    sleep(Duration::from_millis(100)).await;
                }
            },
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::error!(%error, "TCPMUX 连接任务异常退出");
            },
        }
    }
}

async fn connect(mut tcp: TcpStream, peer: IngressPeer, routing: &PublicIngress) -> Result<()> {
    tune_tcp(&tcp);
    let (bytes, head_end) = match timeout(HANDSHAKE_TIMEOUT, read_head(&mut tcp)).await {
        Ok(Ok(head)) => head,
        Ok(Err(ReadError::Closed)) => return Ok(()),
        Ok(Err(ReadError::Io(error))) => return Err(error.into()),
        Ok(Err(ReadError::TooLarge)) => return reply(&mut tcp, HEAD_TOO_LARGE).await,
        Err(_) => return reply(&mut tcp, REQUEST_TIMEOUT).await,
    };
    let request = match parse_head(&bytes[..head_end]) {
        Ok(request) => request,
        Err(response) => return reply(&mut tcp, response).await,
    };
    let route = routing
        .resolve_stream(
            PublicKind::Tcpmux,
            &request.host,
            request
                .credentials
                .as_ref()
                .map(|claim| claim.username.as_str()),
            peer,
        )
        .await;
    let route = match route {
        Ok(Some(route)) => route,
        Ok(None) => return reply(&mut tcp, NOT_FOUND).await,
        Err(error) => {
            tracing::debug!(%error, "TCPMUX 路由查询失败");
            return reply(&mut tcp, UNAVAILABLE).await;
        }
    };
    match basic::check(&route, request.credentials).await {
        Ok(true) => {}
        Ok(false) => return reply(&mut tcp, UNAUTHORIZED).await,
        Err(error) => {
            tracing::debug!(%error, "TCPMUX 认证未完成");
            return reply(&mut tcp, UNAVAILABLE).await;
        }
    }
    let mut work = match routing.open_tcp(&route).await {
        Ok(work) => work,
        Err(error) => {
            if error
                .downcast_ref::<AccessRejection>()
                .is_some_and(AccessRejection::denied)
            {
                return reply(&mut tcp, FORBIDDEN).await;
            }
            tracing::debug!(%error, "TCPMUX 目标当前不可用");
            return reply(&mut tcp, UNAVAILABLE).await;
        }
    };

    let mut revoked = work.revocation();
    tokio::select! {
        biased;
        _ = revoked.changed() => Ok(()),
        result = async {
            // 透传时由目标决定 CONNECT 响应，普通模式保留同次读取中的业务字节
            let sanitized;
            let prefix = if route.config.connect_passthrough && request.has_proxy_auth {
                // 代理凭据用于当前入口，不能进入目标应用或其访问日志
                sanitized = without_proxy_auth(&bytes, head_end);
                sanitized.as_slice()
            } else if route.config.connect_passthrough {
                bytes.as_slice()
            } else {
                reply(&mut tcp, OK).await?;
                &bytes[head_end..]
            };
            timeout(HANDSHAKE_TIMEOUT, work.write_all(prefix))
                .await
                .context("TCPMUX 转发已读字节超时")??;
            copy_bidirectional(&mut tcp, &mut work)
                .await
                .context("TCPMUX 双向转发")?;
            Ok(())
        } => result,
    }
}

async fn reply(tcp: &mut TcpStream, response: &[u8]) -> Result<()> {
    timeout(HANDSHAKE_TIMEOUT, tcp.write_all(response))
        .await
        .context("TCPMUX 响应超时")??;
    Ok(())
}

enum ReadError {
    Closed,
    TooLarge,
    Io(io::Error),
}

/// 仅读取固定上限的请求头，并保留已经从 socket 取出的业务前缀
async fn read_head(tcp: &mut TcpStream) -> std::result::Result<(Vec<u8>, usize), ReadError> {
    let mut bytes = Vec::with_capacity(2048);
    let mut buffer = [0; 2048];
    while bytes.len() < MAX_HEAD_BYTES {
        let remaining = (MAX_HEAD_BYTES - bytes.len()).min(buffer.len());
        let size = tcp
            .read(&mut buffer[..remaining])
            .await
            .map_err(ReadError::Io)?;
        if size == 0 {
            return Err(ReadError::Closed);
        }
        let resume = bytes.len().saturating_sub(3);
        bytes.extend_from_slice(&buffer[..size]);
        if let Some(offset) = bytes[resume..]
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
        {
            return Ok((bytes, resume + offset + 4));
        }
    }
    Err(ReadError::TooLarge)
}

struct ConnectRequest {
    host: String,
    credentials: Option<basic::Credentials>,
    has_proxy_auth: bool,
}

fn without_proxy_auth(bytes: &[u8], head_end: usize) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(bytes.len());
    for line in bytes[..head_end].split_inclusive(|&byte| byte == b'\n') {
        let credential = line
            .iter()
            .position(|&byte| byte == b':')
            .is_some_and(|colon| line[..colon].eq_ignore_ascii_case(b"proxy-authorization"));
        if !credential {
            prefix.extend_from_slice(line);
        }
    }
    prefix.extend_from_slice(&bytes[head_end..]);
    prefix
}

fn parse_head(head: &[u8]) -> std::result::Result<ConnectRequest, &'static [u8]> {
    if head.starts_with(b"\r\n")
        || head.split_inclusive(|&byte| byte == b'\n').any(|line| {
            line.strip_suffix(b"\r\n")
                .is_none_or(|data| data.contains(&b'\r'))
        })
    {
        return Err(BAD_REQUEST);
    }
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(head) {
        Ok(httparse::Status::Complete(end)) if end == head.len() => {}
        Err(httparse::Error::TooManyHeaders) => return Err(HEAD_TOO_LARGE),
        _ => return Err(BAD_REQUEST),
    }
    if request.method != Some("CONNECT") {
        return Err(METHOD_NOT_ALLOWED);
    }

    let authority: Authority = request
        .path
        .ok_or(BAD_REQUEST)?
        .parse()
        .map_err(|_| BAD_REQUEST)?;
    let (host, port) = authority_parts(&authority).ok_or(BAD_REQUEST)?;
    let mut host_seen = false;
    let mut length_seen = false;
    let mut proxy_auth = None;
    for header in request.headers {
        if header.name.eq_ignore_ascii_case("host") {
            if host_seen {
                return Err(BAD_REQUEST);
            }
            let declared = Authority::try_from(header.value).map_err(|_| BAD_REQUEST)?;
            let (declared_host, declared_port) = authority_parts(&declared).ok_or(BAD_REQUEST)?;
            if !host.eq_ignore_ascii_case(declared_host)
                || (port.is_some() && declared_port.is_some() && port != declared_port)
            {
                return Err(BAD_REQUEST);
            }
            host_seen = true;
        } else if header.name.eq_ignore_ascii_case("proxy-authorization") {
            if proxy_auth.replace(header.value).is_some() {
                return Err(BAD_REQUEST);
            }
        } else if header.name.eq_ignore_ascii_case("content-length") {
            if length_seen
                || header.value.is_empty()
                || !header.value.iter().all(|&byte| byte == b'0')
            {
                return Err(BAD_REQUEST);
            }
            length_seen = true;
        } else if header.name.eq_ignore_ascii_case("transfer-encoding")
            || header.name.eq_ignore_ascii_case("expect")
            || header.name.eq_ignore_ascii_case("trailer")
        {
            return Err(BAD_REQUEST);
        }
    }
    Ok(ConnectRequest {
        host: host.to_ascii_lowercase(),
        credentials: proxy_auth.and_then(basic::credentials),
        has_proxy_auth: proxy_auth.is_some(),
    })
}

/// 允许 FRP 客户端发送无端口域名，端口只用于校验，不参与后端目标选择
fn authority_parts(authority: &Authority) -> Option<(&str, Option<u16>)> {
    let input = authority.as_str();
    if input.contains(['@', '%']) {
        return None;
    }
    let host = authority.host();
    let tail = input.get(host.len()..)?;
    let port = if tail.is_empty() {
        None
    } else {
        Some(authority.port_u16().filter(|&port| port != 0)?)
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    (!host.is_empty()).then_some((host, port))
}

//! TLS SNI 直通及 HTTP CONNECT 流接入。

use super::{BoxStream, Business, HEADER_TIMEOUT, Protocol, Route, credentials};
use anyhow::{Context, Result, ensure};
use hyper::http::uri::Authority;
use rustls::server::Acceptor;
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::TcpStream,
    time::timeout,
};
use tunnel_storage::normalize_public_host;

const MAX_HELLO: usize = 64 * 1024;
const MAX_CONNECT_HEADER: usize = 16 * 1024;
const TLS_UNRECOGNIZED_NAME: &[u8] = &[21, 3, 3, 0, 2, 2, 112];
const CONNECT_OK: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const UNAUTHORIZED: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Restricted\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

pub(super) async fn https(
    mut socket: BoxStream,
    peer: SocketAddr,
    local: SocketAddr,
    business: &Business,
) -> Result<()> {
    let (host, prefix) = timeout(HEADER_TIMEOUT, read_client_hello(&mut socket)).await??;
    let route = business.resolve(Protocol::Https, &host, "", "");
    let Some(route) = route else {
        timeout(HEADER_TIMEOUT, socket.write_all(TLS_UNRECOGNIZED_NAME)).await??;
        return Ok(());
    };
    relay(socket, peer, local, route, &prefix, None).await
}

pub(super) async fn connect(
    mut socket: TcpStream,
    peer: SocketAddr,
    business: &Business,
) -> Result<()> {
    let (prefix, size) = timeout(HEADER_TIMEOUT, read_connect_header(&mut socket)).await??;
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    ensure!(
        request.parse(&prefix[..size])?.is_complete(),
        "FRP CONNECT 请求首部不完整"
    );
    ensure!(
        request.method == Some("CONNECT"),
        "FRP TCPMUX 需要 CONNECT 方法"
    );
    let target = request.path.context("FRP CONNECT 缺少目标")?;
    let host = normalize_public_host(Authority::try_from(target)?.host())?;
    let credentials = request
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("proxy-authorization"))
        .and_then(|header| credentials(header.value));
    let username = credentials.as_ref().map_or("", |value| &value.user);
    let Some(route) = business.resolve(Protocol::Connect, &host, "", username) else {
        timeout(HEADER_TIMEOUT, socket.write_all(NOT_FOUND)).await??;
        return Ok(());
    };
    if !route.check_auth(credentials.as_ref()) {
        timeout(HEADER_TIMEOUT, socket.write_all(UNAUTHORIZED)).await??;
        return Ok(());
    }
    let local = socket.local_addr()?;
    let socket = Box::new(socket);
    if business.connect_passthrough {
        relay(socket, peer, local, route, &prefix, None).await
    } else {
        relay(
            socket,
            peer,
            local,
            route,
            &prefix[size..],
            Some(CONNECT_OK),
        )
        .await
    }
}

async fn relay(
    mut socket: BoxStream,
    peer: SocketAddr,
    local: SocketAddr,
    route: Arc<Route>,
    prefix: &[u8],
    reply: Option<&[u8]>,
) -> Result<()> {
    let (mut work, _) = route.open(Some(peer), Some(local)).await?;
    tokio::select! {
        biased;
        _ = route.stopped.cancelled() => Ok(()),
        result = async {
            if let Some(reply) = reply {
                timeout(HEADER_TIMEOUT, socket.write_all(reply)).await??;
            }
            if !prefix.is_empty() {
                timeout(HEADER_TIMEOUT, work.write_all(prefix)).await??;
                timeout(HEADER_TIMEOUT, work.flush()).await??;
            }
            copy_bidirectional(&mut socket, &mut work).await?;
            Ok(())
        } => result,
    }
}

async fn read_connect_header(socket: &mut TcpStream) -> Result<(Vec<u8>, usize)> {
    let mut prefix = Vec::with_capacity(1024);
    let mut chunk = [0; 4096];
    loop {
        let limit = chunk.len().min(MAX_CONNECT_HEADER - prefix.len());
        ensure!(limit > 0, "FRP CONNECT 请求首部超过上限");
        let count = socket.read(&mut chunk[..limit]).await?;
        ensure!(count != 0, "FRP CONNECT 请求提前结束");
        let scan = prefix.len().saturating_sub(3);
        prefix.extend_from_slice(&chunk[..count]);
        if let Some(end) = prefix[scan..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            return Ok((prefix, scan + end + 4));
        }
    }
}

async fn read_client_hello(socket: &mut BoxStream) -> Result<(String, Vec<u8>)> {
    let mut parser = Acceptor::default();
    let mut prefix = Vec::with_capacity(1024);
    let mut chunk = [0; 4096];
    loop {
        let limit = chunk.len().min(MAX_HELLO - prefix.len());
        ensure!(limit > 0, "FRP TLS ClientHello 超过上限");
        let count = socket.read(&mut chunk[..limit]).await?;
        ensure!(count != 0, "FRP TLS ClientHello 提前结束");
        let mut data = &chunk[..count];
        prefix.extend_from_slice(data);
        while !data.is_empty() {
            ensure!(
                parser.read_tls(&mut data)? > 0,
                "FRP TLS ClientHello 无法继续解析"
            );
            if let Some(accepted) = parser.accept().map_err(|(error, _)| error)? {
                let host = accepted
                    .client_hello()
                    .server_name()
                    .map(normalize_public_host)
                    .transpose()?
                    .unwrap_or_default();
                return Ok((host, prefix));
            }
        }
    }
}

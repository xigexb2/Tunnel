//! HTTPS 透传保留 TLS 记录，终止路由按 SNI 提供业务证书

use super::{IngressPeer, PublicIngress, http};
use anyhow::{Context, Result, ensure};
use rustls::server::{Accepted, Acceptor};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::TcpStream,
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::StartHandshake;
use tunnel_pki as pki;
use tunnel_storage::PublicKind;

pub(super) mod domain_tls;
pub(super) mod identity;

const MAX_HELLO_PREFIX: usize = 64 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const UNRECOGNIZED_NAME: [u8; 7] = [21, 3, 3, 0, 2, 2, 112];

/// 同一端口只解析一次 ClientHello，先按实际端口和域名确定握手归属。
pub(super) async fn serve(
    mut socket: TcpStream,
    peer: IngressPeer,
    routing: Arc<PublicIngress>,
    domains: &domain_tls::DomainTls,
) -> Result<()> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let (hello, prefix) = timeout_at(deadline, read_hello(&mut socket))
        .await
        .context("读取 TLS ClientHello 超时")??;
    let Some(name) = hello.client_hello().server_name().map(str::to_owned) else {
        return reject(&mut socket).await;
    };
    let kind = timeout_at(
        deadline,
        routing
            .state
            .db
            .public_tls_route_kind(&name, peer.actual_local_port),
    )
    .await
    .context("查询 TLS 入口超时")??;
    match kind {
        Some(PublicKind::Https) => {
            drop(hello);
            return passthrough(socket, peer, routing, name, prefix).await;
        }
        Some(PublicKind::Wss | PublicKind::Http) => {}
        _ => return reject(&mut socket).await,
    }
    drop(prefix);
    let (tls, expires_at) = timeout_at(deadline, async {
        let start = StartHandshake::from_parts(hello, socket);
        let generation = domains
            .resolve(&routing.state, &name)
            .await?
            .context("未配置匹配该域名的公网证书")?;
        ensure!(generation.expires_at > pki::now(), "业务证书已过期");
        let tls = start.into_stream(generation.config).await?;
        Ok::<_, anyhow::Error>((tls, generation.expires_at))
    })
    .await??;
    let alpn = match tls.get_ref().1.alpn_protocol() {
        Some(b"h2") => http::Alpn::Http2,
        _ => http::Alpn::Http1,
    };
    let lifetime = expires_at.saturating_sub(pki::now()).max(0) as u64;
    timeout(
        Duration::from_secs(lifetime),
        http::serve(tls, peer, routing, Some((&name, alpn))),
    )
    .await
    .context("当前业务证书代次已到期")?
}

/// 未注册和访问被拒使用同一个 TLS 告警。
async fn reject(socket: &mut TcpStream) -> Result<()> {
    timeout(Duration::from_secs(1), socket.write_all(&UNRECOGNIZED_NAME)).await??;
    Ok(())
}

async fn passthrough(
    mut socket: TcpStream,
    peer: IngressPeer,
    routing: Arc<PublicIngress>,
    name: String,
    prefix: Vec<u8>,
) -> Result<()> {
    let Some(route) = routing
        .resolve_stream(PublicKind::Https, &name, None, peer)
        .await?
    else {
        return reject(&mut socket).await;
    };
    let mut target = routing
        .open_tcp(&route, tunnel_session::ActiveLinkKind::PublicTls)
        .await?;
    let mut revoked = target.revocation();
    tokio::select! {
        biased;
        _ = revoked.changed() => Ok(()),
        result = async {
            timeout(HANDSHAKE_TIMEOUT, target.write_all(&prefix))
                .await
                .context("转发 TLS ClientHello 超时")??;
            drop(prefix);
            copy_bidirectional(&mut socket, &mut target).await?;
            Ok(())
        } => result,
    }
}

/// 只读取握手所需的完整 TLS 记录，避免误吞透传数据或截断紧随其后的记录。
async fn read_hello(socket: &mut TcpStream) -> Result<(Accepted, Vec<u8>)> {
    let mut parser = Acceptor::default();
    let mut prefix = Vec::with_capacity(2048);
    loop {
        let offset = prefix.len();
        let header = offset + 5;
        ensure!(header <= MAX_HELLO_PREFIX, "TLS ClientHello 超出读取上限");
        prefix.resize(header, 0);
        socket.read_exact(&mut prefix[offset..]).await?;
        let len = u16::from_be_bytes([prefix[offset + 3], prefix[offset + 4]]) as usize;
        ensure!(
            len > 0 && header + len <= MAX_HELLO_PREFIX,
            "TLS 握手记录长度无效"
        );
        prefix.resize(header + len, 0);
        socket.read_exact(&mut prefix[header..]).await?;
        let mut next = &prefix[offset..];
        while !next.is_empty() {
            ensure!(
                parser.read_tls(&mut next)? != 0,
                "TLS ClientHello 无法继续解析"
            );
        }
        if let Some(hello) = parser
            .accept()
            .map_err(|(error, _)| error)
            .context("TLS ClientHello 无效")?
        {
            return Ok((hello, prefix));
        }
    }
}

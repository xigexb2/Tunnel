//! HTTPS 透传保留 TLS 记录，独立的终止入口按 SNI 提供业务证书

use super::{IngressPeer, PublicIngress, http};
use anyhow::{Context, Result, ensure};
use rustls::server::Acceptor;
use std::{future::Future, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::LazyConfigAcceptor;
use tunnel_pki as pki;
use tunnel_storage::{PublicKind, SecurityProtocol};
use tunnel_transport as wire;

mod domain_tls;
pub(super) mod identity;

const MAX_HELLO_PREFIX: usize = 64 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONNECTIONS: usize = 512;
const UNRECOGNIZED_NAME: [u8; 7] = [21, 3, 3, 0, 2, 2, 112];

/// 通过 SNI 选择目标，业务 TLS 仍由访问者与目标应用协商
pub(super) async fn run(listener: TcpListener, routing: Arc<PublicIngress>) -> Result<()> {
    serve(
        listener,
        routing.trusted_proxies.clone(),
        move |socket, peer| passthrough(socket, peer, routing.clone()),
    )
    .await
}

/// 证书校验通过后替换供新握手使用的配置，存量连接保留自己的配置引用
pub(super) async fn run_termination(
    listener: TcpListener,
    routing: Arc<PublicIngress>,
    runtime: Option<Arc<identity::PublicCertificates>>,
) -> Result<()> {
    let current = runtime.as_ref().map(|runtime| runtime.subscribe());
    let lease = runtime
        .as_ref()
        .map(|runtime| runtime.lease(identity::Lane::Https));
    if let (Some(current), Some(lease)) = (&current, &lease)
        && let Some(initial) = current.borrow().as_ref()
    {
        lease.applied(initial);
    }
    let domains = Arc::new(domain_tls::DomainTls::default());
    serve(
        listener,
        routing.trusted_proxies.clone(),
        move |socket, peer| {
            let fallback = current
                .as_ref()
                .and_then(|current| current.borrow().clone());
            let domains = domains.clone();
            let routing = routing.clone();
            async move {
                let (tls, name, expires_at) = timeout(HANDSHAKE_TIMEOUT, async {
                    let start = LazyConfigAcceptor::new(Acceptor::default(), socket).await?;
                    let name = start
                        .client_hello()
                        .server_name()
                        .context("HTTPS 终止要求客户端提供 SNI")?
                        .to_owned();
                    let generation = domains
                        .resolve(&routing.state, &name)
                        .await?
                        .or(fallback)
                        .context("未配置匹配该域名的公网证书")?;
                    ensure!(generation.expires_at > pki::now(), "业务证书已过期");
                    let tls = start.into_stream(generation.config).await?;
                    Ok::<_, anyhow::Error>((tls, name, generation.expires_at))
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
        },
    )
    .await
}

async fn serve<F, S>(
    listener: TcpListener,
    trusted: crate::TrustedProxyPeers,
    handle: F,
) -> Result<()>
where
    F: Fn(TcpStream, IngressPeer) -> S + Send + Sync + 'static,
    S: Future<Output = Result<()>> + Send + 'static,
{
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let handle = Arc::new(handle);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept() => {
                let (mut socket, peer) = result.context("接受 HTTPS 业务连接")?;
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                wire::tune_tcp(&socket);
                let trusted = trusted.clone();
                let handle = handle.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = async {
                        let actual_local_port = socket.local_addr()?.port();
                        let (source, destination) = trusted.connection_addresses(&mut socket, peer).await?;
                        let peer = IngressPeer { source, destination, actual_local_port, protocol: SecurityProtocol::Https };
                        handle(socket, peer).await
                    }.await {
                        tracing::debug!(%error, "HTTPS 业务连接已结束");
                    }
                });
            }
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::error!(%error, "HTTPS 业务任务异常退出");
            },
        }
    }
}

async fn passthrough(
    mut socket: TcpStream,
    peer: IngressPeer,
    routing: Arc<PublicIngress>,
) -> Result<()> {
    let (name, prefix) = timeout(HANDSHAKE_TIMEOUT, read_hello(&mut socket))
        .await
        .context("读取 TLS ClientHello 超时")??;
    let route = match name {
        Some(name) => {
            routing
                .resolve_stream(PublicKind::Https, &name, None, peer)
                .await?
        }
        None => None,
    };
    let Some(route) = route else {
        // 无 SNI、未注册和访问被拒使用同一响应，不泄漏路由信息
        timeout(Duration::from_secs(1), socket.write_all(&UNRECOGNIZED_NAME)).await??;
        return Ok(());
    };
    let mut target = routing.open_tcp(&route).await?;
    let mut revoked = target.revocation();
    tokio::select! {
        biased;
        _ = revoked.changed() => Ok(()),
        result = async {
            timeout(HANDSHAKE_TIMEOUT, target.write_all(&prefix))
                .await
                .context("转发 TLS ClientHello 超时")??;
            copy_bidirectional(&mut socket, &mut target).await?;
            Ok(())
        } => result,
    }
}

async fn read_hello(socket: &mut TcpStream) -> Result<(Option<String>, Vec<u8>)> {
    let mut parser = Acceptor::default();
    let mut prefix = Vec::with_capacity(1024);
    let mut chunk = [0; 4096];
    loop {
        let remaining = MAX_HELLO_PREFIX - prefix.len();
        ensure!(remaining != 0, "TLS ClientHello 超出 64 KiB 读取上限");
        let limit = chunk.len().min(remaining);
        let count = socket.read(&mut chunk[..limit]).await?;
        ensure!(count != 0, "TLS 握手在 ClientHello 完成前结束");
        // 包括同次读取越过 ClientHello 的数据，全部按原顺序交给目标
        let mut next = &chunk[..count];
        prefix.extend_from_slice(next);
        while !next.is_empty() {
            ensure!(
                parser.read_tls(&mut next)? != 0,
                "TLS ClientHello 无法继续解析"
            );
            let accepted = parser
                .accept()
                .map_err(|(error, _)| error)
                .context("TLS ClientHello 无效")?;
            if let Some(hello) = accepted {
                return Ok((
                    hello.client_hello().server_name().map(str::to_owned),
                    prefix,
                ));
            }
        }
    }
}

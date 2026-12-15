//! 同端口处理明文 HTTP、CONNECT、WebSocket 与按 SNI 分流的 TLS。

use super::super::super::{IngressPeer, PublicIngress, WebTransport, http, https};
use crate::acme_http::WebListener;
use anyhow::{Context, Result};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpStream, sync::Semaphore, task::JoinSet, time::timeout};
use tunnel_storage::SecurityProtocol;
use tunnel_transport::accept_tcp;

const IDENTIFY_TIMEOUT: Duration = Duration::from_secs(5);
const TLS_HANDSHAKE_RECORD: u8 = 22;

pub(super) async fn run(
    listener: WebListener,
    routing: Arc<PublicIngress>,
    limit: Arc<Semaphore>,
) -> Result<()> {
    let domains = Arc::new(https::domain_tls::DomainTls::default());
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            incoming = accept_tcp(listener.socket()) => {
                let (socket, peer) = incoming.context("接受共享业务 TCP 连接")?;
                let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
                let routing = routing.clone();
                let domains = domains.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let result = serve(socket, peer, routing, &domains).await;
                    if let Err(error) = result {
                        tracing::debug!(%error, "共享业务 TCP 连接已结束");
                    }
                });
            }
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::error!(%error, "共享业务 TCP 任务异常退出");
            },
        }
    }
}

async fn serve(
    mut socket: TcpStream,
    remote: SocketAddr,
    routing: Arc<PublicIngress>,
    domains: &https::domain_tls::DomainTls,
) -> Result<()> {
    tunnel_transport::tune_tcp(&socket);
    let actual_local_port = socket.local_addr()?.port();
    let (source, destination, first) = timeout(IDENTIFY_TIMEOUT, async {
        let (source, destination) = routing
            .trusted_proxies
            .connection_addresses(&mut socket, remote)
            .await?;
        let mut first = [0];
        let bytes = socket.peek(&mut first).await?;
        Ok::<_, anyhow::Error>((source, destination, (bytes != 0).then_some(first[0])))
    })
    .await??;
    let Some(first) = first else { return Ok(()) };
    let (protocol, web) = if first == TLS_HANDSHAKE_RECORD {
        (SecurityProtocol::Https, WebTransport::Tls)
    } else {
        (SecurityProtocol::Http, WebTransport::Plain)
    };
    let peer = IngressPeer {
        source,
        destination,
        actual_local_port,
        protocol,
        web: Some(web),
    };
    match web {
        WebTransport::Tls => https::serve(socket, peer, routing, domains).await,
        _ => http::serve(socket, peer, routing, None).await,
    }
}

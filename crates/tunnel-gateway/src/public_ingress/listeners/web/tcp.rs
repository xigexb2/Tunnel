//! 同一个业务 TCP 端口识别明文 HTTP 与 TLS 握手

use super::super::super::{IngressPeer, PublicIngress, WebTransport, http, https};
use anyhow::{Context, Result};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
use tunnel_storage::SecurityProtocol;

const IDENTIFY_TIMEOUT: Duration = Duration::from_secs(5);
const TLS_HANDSHAKE_RECORD: u8 = 22;
type Fallback = watch::Receiver<Option<https::identity::Generation>>;

pub(super) async fn run(
    listener: TcpListener,
    routing: Arc<PublicIngress>,
    limit: Arc<Semaphore>,
) -> Result<()> {
    let domains = Arc::new(https::domain_tls::DomainTls::default());
    let fallback = routing
        .endpoints
        .certificates()
        .map(|runtime| runtime.subscribe());
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            incoming = listener.accept() => {
                let (socket, peer) = incoming.context("接受业务 Web 连接")?;
                let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
                let routing = routing.clone();
                let domains = domains.clone();
                let fallback = fallback.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = serve(socket, peer, routing, &domains, fallback.as_ref()).await {
                        tracing::debug!(%error, "业务 Web 连接已结束");
                    }
                });
            }
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::error!(%error, "业务 Web TCP 任务异常退出");
            },
        }
    }
}

async fn serve(
    mut socket: TcpStream,
    remote: SocketAddr,
    routing: Arc<PublicIngress>,
    domains: &https::domain_tls::DomainTls,
    fallback: Option<&Fallback>,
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
        WebTransport::Tls => {
            let fallback = fallback.and_then(|current| current.borrow().clone());
            https::serve_terminated(socket, peer, routing, domains, fallback).await
        }
        _ => http::serve(socket, peer, routing, None).await,
    }
}

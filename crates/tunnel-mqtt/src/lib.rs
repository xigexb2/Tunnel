//! 将外部 MQTT Broker 承载为带双向认证的隧道字节流。

mod broker;
mod raw;
mod rotation;
mod session;
mod topics;

use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use rustls::{
    ClientConfig, ServerConfig,
    pki_types::{CertificateDer, ServerName},
};
use tokio::{io::DuplexStream, time::timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

pub use broker::BrokerConfig;
pub use topics::PeerTopics;
use topics::Role;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Bridge {
    pub stream: DuplexStream,
    pub peer_certificates: Vec<CertificateDer<'static>>,
}

pub async fn connect(
    config: &BrokerConfig,
    peer: &PeerTopics,
    tls: Arc<ClientConfig>,
    server_name: ServerName<'static>,
) -> Result<Bridge> {
    let mut tls = (*tls).clone();
    tls.enable_early_data = false;
    tls.resumption = rustls::client::Resumption::disabled();
    let link = raw::Link::open(config, peer, Role::Client).await?;
    let (stream, link) = link.into_stream();
    let tls = timeout(
        HANDSHAKE_TIMEOUT,
        TlsConnector::from(Arc::new(tls)).connect(server_name, stream),
    )
    .await
    .context("MQTT 隧道服务端认证超时")??;
    finish(tls.into(), link, peer.clone(), Role::Client).await
}

pub async fn accept(
    config: &BrokerConfig,
    peer: &PeerTopics,
    tls: Arc<ServerConfig>,
) -> Result<Bridge> {
    let mut tls = (*tls).clone();
    tls.max_early_data_size = 0;
    tls.send_half_rtt_data = false;
    tls.send_tls13_tickets = 0;
    let mut link = raw::Link::open(config, peer, Role::Server).await?;
    link.wait_for_peer().await?;
    let (stream, link) = link.into_stream();
    let tls = timeout(
        HANDSHAKE_TIMEOUT,
        TlsAcceptor::from(Arc::new(tls)).accept(stream),
    )
    .await
    .context("MQTT 隧道客户端认证超时")??;
    finish(tls.into(), link, peer.clone(), Role::Server).await
}

async fn finish(
    tls: TlsStream<DuplexStream>,
    link: raw::Transport,
    peer: PeerTopics,
    role: Role,
) -> Result<Bridge> {
    let (_, state) = tls.get_ref();
    ensure!(
        state.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
        "MQTT 隧道要求端到端 TLS 1.3"
    );
    let peer_certificates = state
        .peer_certificates()
        .filter(|chain| !chain.is_empty())
        .context("MQTT 隧道要求对端证书")?
        .to_vec();
    let stream = session::start(tls, link, peer, role).await?;
    Ok(Bridge {
        stream,
        peer_certificates,
    })
}

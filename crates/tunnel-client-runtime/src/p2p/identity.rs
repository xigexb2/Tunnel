//! 只信任网关签发并绑定本次 XTCP 授权的对端身份。

use anyhow::{Result, ensure};
use quinn::{
    ClientConfig, ServerConfig, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rcgen::KeyPair;
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use std::{sync::Arc, time::Duration};
use tunnel_protocol::p2p::TRUST_MAX;

pub(super) const SERVER_NAME: &str = "p2p.invalid";
const ALPN: &[u8] = b"xigexb-p2p/1";
const KEEPALIVE: Duration = Duration::from_secs(1);
// 为短时丢包和重传留出余量，同时缩短持续断链后的直连探测等待。
const IDLE_TIMEOUT: quinn::VarInt = quinn::VarInt::from_u32(4_000);

pub(super) struct Identity {
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

impl Identity {
    pub(super) fn managed(key: &str, certificate: Vec<u8>) -> Result<Self> {
        ensure!(
            !certificate.is_empty() && certificate.len() <= TRUST_MAX,
            "XTCP 签发证书长度无效"
        );
        let key = KeyPair::from_pem(key)?;
        Ok(Self {
            certificate: CertificateDer::from(certificate),
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        })
    }

    pub(super) fn client(self, peer: Vec<u8>) -> Result<ClientConfig> {
        let mut tls =
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(roots(peer)?)
                .with_client_auth_cert(vec![self.certificate], self.key)?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.resumption = rustls::client::Resumption::disabled();
        let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        config.transport_config(transport(false, false));
        Ok(config)
    }

    pub(super) fn server(self, peer: Vec<u8>, reuse: bool) -> Result<ServerConfig> {
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots(peer)?)).build()?;
        let mut tls =
            rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_client_cert_verifier(verifier)
                .with_single_cert(vec![self.certificate], self.key)?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.send_tls13_tickets = 0;
        let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        config
            .transport_config(transport(true, reuse))
            .migration(false);
        Ok(config)
    }
}

fn roots(peer: Vec<u8>) -> Result<RootCertStore> {
    ensure!(
        !peer.is_empty() && peer.len() <= TRUST_MAX,
        "直连信任锚长度无效"
    );
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(peer))?;
    Ok(roots)
}

fn transport(provider: bool, reuse: bool) -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    config
        .max_concurrent_uni_streams(0_u8.into())
        .max_concurrent_bidi_streams(
            if !provider {
                0
            } else if reuse {
                super::reusable::MAX_STREAMS
            } else {
                1
            }
            .into(),
        )
        .datagram_receive_buffer_size(None)
        .keep_alive_interval(Some(KEEPALIVE))
        .max_idle_timeout(Some(IDLE_TIMEOUT.into()));
    Arc::new(config)
}

//! 只信任网关签发并绑定本次 XTCP 授权的对端身份。

use anyhow::{Result, ensure};
use quinn::{
    ClientConfig, ServerConfig, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use std::{sync::Arc, time::Duration};
use tunnel_pki::{pqc_provider, quic_initial_suite, validate_pqc_certificate};
use tunnel_protocol::p2p::TRUST_MAX;

pub(super) const SERVER_NAME: &str = "p2p.invalid";
const ALPN: &[u8] = b"xigexb-p2p/2";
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
        let certificate = CertificateDer::from(certificate);
        validate_pqc_certificate(&certificate)?;
        Ok(Self {
            certificate,
            key: PrivateKeyDer::from_pem_slice(key.as_bytes())?,
        })
    }

    pub(super) fn client(self, peer: Vec<u8>) -> Result<ClientConfig> {
        let mut tls = rustls::ClientConfig::builder_with_provider(pqc_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots(peer)?)
            .with_client_auth_cert(vec![self.certificate], self.key)?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.resumption = rustls::client::Resumption::disabled();
        let crypto = QuicClientConfig::with_initial(Arc::new(tls), quic_initial_suite())?;
        let mut config = ClientConfig::new(Arc::new(crypto));
        config.transport_config(transport(false, false));
        Ok(config)
    }

    pub(super) fn server(self, peer: Vec<u8>, reuse: bool) -> Result<ServerConfig> {
        let provider = pqc_provider();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots(peer)?), provider.clone())
                .build()?;
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.certificate], self.key)?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.send_tls13_tickets = 0;
        let crypto = QuicServerConfig::with_initial(Arc::new(tls), quic_initial_suite())?;
        let mut config = ServerConfig::with_crypto(Arc::new(crypto));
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
    let peer = CertificateDer::from(peer);
    validate_pqc_certificate(&peer)?;
    let mut roots = RootCertStore::empty();
    roots.add(peer)?;
    Ok(roots)
}

fn transport(provider: bool, reuse: bool) -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    config.crypto_buffer_size(tunnel_pki::QUIC_CRYPTO_BUFFER_BYTES);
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

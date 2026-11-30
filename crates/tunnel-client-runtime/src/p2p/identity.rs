//! 每次 XTCP 访问单独生成用途受限的对端证书，只在该访问中信任

use anyhow::{Result, ensure};
use quinn::{
    ClientConfig, ServerConfig, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use std::{sync::Arc, time::Duration};
use time::{Duration as DateDuration, OffsetDateTime};
use tunnel_protocol::p2p::{SESSION_SECONDS, TRUST_MAX};
use uuid::Uuid;

pub(super) const SERVER_NAME: &str = "p2p.invalid";
const ALPN: &[u8] = b"xigexb-p2p/1";

pub(super) struct Identity {
    pub(super) trust: Vec<u8>,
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
            trust: Vec::new(),
            certificate: CertificateDer::from(certificate),
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        })
    }

    pub(super) fn generate(provider: bool) -> Result<Self> {
        let now = OffsetDateTime::now_utc();
        // 临时 CA 每次访问唯一。签完一张指定用途的叶证书后即释放 CA 私钥。
        let mut ca = CertificateParams::default();
        ca.distinguished_name
            .push(DnType::CommonName, Uuid::new_v4().to_string());
        ca.not_before = now - DateDuration::seconds(60);
        ca.not_after = now + DateDuration::seconds(SESSION_SECONDS + 60);
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate()?;
        let ca = ca.self_signed(&ca_key)?;

        let mut leaf = CertificateParams::new(vec![SERVER_NAME.to_owned()])?;
        leaf.distinguished_name
            .push(DnType::CommonName, Uuid::new_v4().to_string());
        leaf.not_before = now - DateDuration::seconds(60);
        leaf.not_after = now + DateDuration::seconds(SESSION_SECONDS + 60);
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.extended_key_usages = vec![if provider {
            ExtendedKeyUsagePurpose::ServerAuth
        } else {
            ExtendedKeyUsagePurpose::ClientAuth
        }];
        let key = KeyPair::generate()?;
        let leaf = leaf.signed_by(&key, &ca, &ca_key)?;
        Ok(Self {
            trust: ca.der().to_vec(),
            certificate: leaf.der().clone(),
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
        .keep_alive_interval(Some(Duration::from_secs(5)));
    Arc::new(config)
}

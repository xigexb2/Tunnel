//! 单文件导入业务叶证书、证书链和私钥，确认完整后热切换

use anyhow::{Result, ensure};
use rustls::{
    ServerConfig,
    client::verify_server_name,
    crypto::ring,
    pki_types::{CertificateDer, ServerName},
    server::{ClientHello, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::sync::Arc;
use tunnel_pki as pki;
use x509_parser::{extensions::ParsedExtension, prelude::parse_x509_certificate};

mod runtime;
mod source;
pub(in crate::public_ingress) use runtime::Lane;
pub use runtime::{CertificateReloadError, CertificateSnapshot, PublicCertificates};
use source::Candidate;
pub use source::PublicIdentitySource;

#[derive(Clone)]
pub(in crate::public_ingress) struct Generation {
    pub config: Arc<ServerConfig>,
    pub expires_at: i64,
    pub fingerprint: String,
    pub loaded_at: i64,
}

#[derive(Debug)]
struct DomainCertificate(Arc<CertifiedKey>);

impl ResolvesServerCert for DomainCertificate {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = ServerName::try_from(hello.server_name()?).ok()?;
        let leaf = ParsedCertificate::try_from(self.0.end_entity_cert().ok()?).ok()?;
        verify_server_name(&leaf, &name).ok()?;
        Some(self.0.clone())
    }
}

async fn parse(candidate: Candidate) -> Result<Generation> {
    tokio::task::spawn_blocking(move || build(candidate)).await?
}

fn build(candidate: Candidate) -> Result<Generation> {
    let (chain, key) = candidate.parse()?;
    let expires_at = validate_chain(&chain)?;
    // 代次取自公开证书链 DER，包含各证书长度，私钥摘要不进入可见状态。
    let mut public_chain = Vec::new();
    for certificate in &chain {
        let bytes = certificate.as_ref();
        public_chain.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        public_chain.extend_from_slice(bytes);
    }
    let fingerprint = pki::fingerprint(&public_chain);
    let certificate = CertifiedKey::from_der(chain, key, &ring::default_provider())?;
    let mut config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(DomainCertificate(Arc::new(certificate))));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Generation {
        config: Arc::new(config),
        expires_at,
        fingerprint,
        loaded_at: pki::now(),
    })
}

fn validate_chain(chain: &[CertificateDer<'_>]) -> Result<i64> {
    ensure!(!chain.is_empty(), "HTTPS 证书文件缺少叶证书");
    let parsed = chain
        .iter()
        .map(|certificate| {
            let (remaining, parsed) = parse_x509_certificate(certificate.as_ref())
                .map_err(|_| anyhow::anyhow!("HTTPS 证书格式无效"))?;
            ensure!(remaining.is_empty(), "HTTPS 证书包含额外数据");
            Ok(parsed)
        })
        .collect::<Result<Vec<_>>>()?;
    let now = pki::now();
    let mut expires_at = i64::MAX;
    for (index, cert) in parsed.iter().enumerate() {
        let validity = cert.validity();
        let expiration = validity.not_after.timestamp();
        ensure!(
            validity.not_before.timestamp() <= now && now < expiration,
            "HTTPS 证书尚未生效或已经过期"
        );
        expires_at = expires_at.min(expiration);
        if index == 0 {
            ensure!(!cert.is_ca(), "业务 HTTPS 叶证书不能是 CA");
            ensure!(
                cert.subject_alternative_name()?.is_some_and(|names| {
                    names.value.general_names.iter().any(|name| {
                        matches!(name, x509_parser::extensions::GeneralName::DNSName(_))
                    })
                }),
                "HTTPS 证书必须包含业务域名"
            );
            for extension in cert.extensions() {
                match extension.parsed_extension() {
                    ParsedExtension::ExtendedKeyUsage(usage) => ensure!(
                        usage.server_auth || usage.any,
                        "HTTPS 证书不允许用于服务端认证"
                    ),
                    ParsedExtension::KeyUsage(usage) => {
                        ensure!(usage.digital_signature(), "HTTPS 证书不允许数字签名")
                    }
                    _ => {}
                }
            }
        } else {
            let child = &parsed[index - 1];
            ensure!(
                cert.is_ca() && child.issuer() == cert.subject(),
                "HTTPS 证书链顺序或签发者无效"
            );
            child.verify_signature(Some(cert.public_key()))?;
        }
    }
    Ok(expires_at)
}

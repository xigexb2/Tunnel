//! 单文件导入业务叶证书、证书链和私钥，确认完整后热切换

use anyhow::{Context, Result, ensure};
use rustls::{
    ServerConfig,
    client::verify_server_name,
    crypto::ring,
    pki_types::{CertificateDer, ServerName},
    server::{ClientHello, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{sync::Arc, time::Duration};
use tokio::{sync::watch, time::interval};
use tunnel_pki as pki;
use x509_parser::{extensions::ParsedExtension, prelude::parse_x509_certificate};

mod source;
use source::Candidate;
pub use source::PublicIdentitySource;
const RELOAD_PERIOD: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub(in crate::public_ingress) struct Generation {
    pub config: Arc<ServerConfig>,
    pub expires_at: i64,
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

pub(in crate::public_ingress) async fn load_initial(
    source: &PublicIdentitySource,
) -> Result<Generation> {
    let candidate = source.read().await.context("读取初始 HTTPS 业务证书")?;
    parse(candidate).await.context("初始 HTTPS 业务证书不可用")
}

/// 无效候选不影响当前有效证书。每次切换均替换完整配置引用
pub(in crate::public_ingress) async fn reload(
    source: PublicIdentitySource,
    publish: watch::Sender<Generation>,
) -> Result<()> {
    let mut ticks = interval(RELOAD_PERIOD);
    let mut observed = None;
    let mut last_unavailable = false;
    loop {
        ticks.tick().await;
        let candidate = match source.read().await {
            Ok(candidate) => {
                last_unavailable = false;
                candidate
            }
            Err(error) => {
                if !last_unavailable {
                    tracing::warn!(%error, "HTTPS 业务证书暂不可读");
                    last_unavailable = true;
                }
                continue;
            }
        };
        let digest = candidate.digest();
        if observed.as_ref() == Some(&digest) {
            continue;
        }
        observed = Some(digest);
        match parse(candidate).await {
            Ok(next) => {
                tracing::info!(expires_at = next.expires_at, "HTTPS 业务证书已加载");
                publish.send(next).context("HTTPS 证书监听已经结束")?;
            }
            Err(error) => tracing::warn!(%error, "HTTPS 业务证书候选未通过检查"),
        }
    }
}

async fn parse(candidate: Candidate) -> Result<Generation> {
    tokio::task::spawn_blocking(move || build(candidate)).await?
}

fn build(candidate: Candidate) -> Result<Generation> {
    let (chain, key) = candidate.parse()?;
    let expires_at = validate_chain(&chain)?;
    let certificate = CertifiedKey::from_der(chain, key, &ring::default_provider())?;
    let mut config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(DomainCertificate(Arc::new(certificate))));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Generation {
        config: Arc::new(config),
        expires_at,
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

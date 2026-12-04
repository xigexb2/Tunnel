//! 校验已登记业务域名的证书链和私钥，生成 TLS 握手配置

use anyhow::{Context, Result, ensure};
use rustls::{
    ServerConfig,
    client::verify_server_name,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::{ClientHello, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::sync::Arc;
use tunnel_pki as pki;
use x509_parser::{extensions::ParsedExtension, prelude::parse_x509_certificate};

mod pem;

#[derive(Clone)]
pub(in crate::public_ingress) struct Generation {
    pub config: Arc<ServerConfig>,
    pub expires_at: i64,
    pub fingerprint: String,
    pub loaded_at: i64,
}

#[derive(Debug)]
struct DomainCertificate {
    key: Arc<CertifiedKey>,
    expires_at: i64,
}

impl ResolvesServerCert for DomainCertificate {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = ServerName::try_from(hello.server_name()?).ok()?;
        if self.expires_at <= pki::now() {
            return None;
        }
        let leaf = ParsedCertificate::try_from(self.key.end_entity_cert().ok()?).ok()?;
        verify_server_name(&leaf, &name).ok()?;
        Some(self.key.clone())
    }
}

pub(in crate::public_ingress) fn uploaded(
    host: &str,
    certificate_pem: &[u8],
    private_key_pem: &[u8],
) -> Result<Generation> {
    ensure!(
        certificate_pem.len() <= 48 * 1024 && private_key_pem.len() <= 16 * 1024,
        "证书链最大 48 KiB，私钥最大 16 KiB"
    );
    let (chain, key) = pem::parse_uploaded(certificate_pem, private_key_pem)?;
    generation(chain, key, host)
}

/// 验证上传材料，返回可公开的指纹和证书链的最早到期时间。
pub fn validate_uploaded_certificate(
    host: &str,
    certificate_pem: &[u8],
    private_key_pem: &[u8],
) -> Result<(String, i64)> {
    let generation = uploaded(host, certificate_pem, private_key_pem)?;
    Ok((generation.fingerprint, generation.expires_at))
}

fn generation(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    host: &str,
) -> Result<Generation> {
    let expires_at = validate_chain(&chain)?;
    validate_domain(&chain[0], host)?;
    // 代次取自公开证书链 DER，包含各证书长度，私钥摘要不进入可见状态。
    let mut public_chain = Vec::new();
    for certificate in &chain {
        let bytes = certificate.as_ref();
        public_chain.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        public_chain.extend_from_slice(bytes);
    }
    let fingerprint = pki::fingerprint(&public_chain);
    let provider = pki::pqc_provider();
    let certificate = CertifiedKey::from_der(chain, key, &provider)
        .context("加载业务 HTTPS 的 ML-DSA-65 证书与私钥")?;
    certificate.keys_match().context("HTTPS 证书与私钥不匹配")?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(DomainCertificate {
            key: Arc::new(certificate),
            expires_at,
        }));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config.send_tls13_tickets = 0;
    Ok(Generation {
        config: Arc::new(config),
        expires_at,
        fingerprint,
        loaded_at: pki::now(),
    })
}

fn validate_domain(leaf: &CertificateDer<'_>, host: &str) -> Result<()> {
    if host.starts_with("*.") {
        let (_, parsed) = parse_x509_certificate(leaf.as_ref())
            .map_err(|_| anyhow::anyhow!("HTTPS 证书格式无效"))?;
        ensure!(
            parsed.subject_alternative_name()?.is_some_and(|names| {
                names.value.general_names.iter().any(|name| {
                    matches!(name, x509_parser::extensions::GeneralName::DNSName(value)
                        if value.eq_ignore_ascii_case(host))
                })
            }),
            "HTTPS 证书不覆盖该通配域名"
        );
        return Ok(());
    }
    let name = ServerName::try_from(host).context("HTTPS 证书域名无效")?;
    let leaf = ParsedCertificate::try_from(leaf)?;
    verify_server_name(&leaf, &name).context("HTTPS 证书不覆盖该域名")?;
    Ok(())
}

fn validate_chain(chain: &[CertificateDer<'_>]) -> Result<i64> {
    pki::validate_pqc_chain(chain).context("业务 HTTPS 需要完整的 ML-DSA-65 证书材料")?;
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
            pki::verify_pqc_certificate_signature(&chain[index - 1], &chain[index])
                .context("验证业务 HTTPS 证书签名")?;
            if let Some(usage) = cert.key_usage()? {
                ensure!(usage.value.key_cert_sign(), "中间证书不允许签发证书");
            }
            if let Some(constraints) = cert.basic_constraints()? {
                let subordinate_cas = parsed[1..index]
                    .iter()
                    .filter(|candidate| candidate.issuer() != candidate.subject())
                    .count();
                ensure!(
                    constraints
                        .value
                        .path_len_constraint
                        .is_none_or(|limit| subordinate_cas <= limit as usize),
                    "HTTPS 证书链超出签发者路径长度约束"
                );
            }
        }
    }
    Ok(expires_at)
}

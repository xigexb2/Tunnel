//! 校验已登记业务域名的证书链和私钥，生成 TLS 握手配置

use anyhow::{Context, Result, ensure};
use rustls::{
    RootCertStore, ServerConfig, SignatureScheme,
    client::{verify_server_cert_signed_by_trust_anchor, verify_server_name},
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    server::{ClientHello, ParsedCertificate, ResolvesServerCert},
    sign::{CertifiedKey, SigningKey},
};
use std::sync::{Arc, LazyLock};
use tunnel_pki as pki;
use x509_parser::{
    extensions::ParsedExtension,
    oid_registry::{
        OID_PKCS1_RSASSAPSS, OID_PKCS1_SHA256WITHRSA, OID_PKCS1_SHA384WITHRSA,
        OID_PKCS1_SHA512WITHRSA, OID_SIG_ECDSA_WITH_SHA256, OID_SIG_ECDSA_WITH_SHA384,
    },
    prelude::{FromDer, SubjectPublicKeyInfo, parse_x509_certificate},
    public_key::PublicKey,
};

mod pem;
mod san;

/// 公网业务仅使用浏览器支持的常规椭圆曲线密钥交换组。
/// 此配置仅用于业务证书，管理面和设备认证继续使用独立的受控密码套件。
pub(in crate::public_ingress) fn business_provider() -> Arc<CryptoProvider> {
    static PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ];
        Arc::new(provider)
    });
    PROVIDER.clone()
}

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
    let (chain, key) = pem::parse_uploaded(certificate_pem, private_key_pem)?;
    generation(chain, key, host, None)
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

/// 对一次 ACME 订单统一检查证书链、私钥和完整域名集合，避免按域名重复解码私钥。
pub fn validate_acme_certificate(
    host: &str,
    additional: &[String],
    certificate_pem: &[u8],
    private_key_pem: &[u8],
) -> Result<(String, i64)> {
    let (chain, key) = pem::parse_uploaded(certificate_pem, private_key_pem)?;
    let generation = generation(chain, key, host, Some(additional))?;
    Ok((generation.fingerprint, generation.expires_at))
}

/// 仅返回业务私钥的算法标识，复用和自定义密钥在申请证书前与订单设置核对。
pub fn business_key_algorithm(pem: &str) -> Result<String> {
    let key = business_provider()
        .key_provider
        .load_private_key(pem::parse_key(pem.as_bytes())?)
        .context("业务私钥格式或算法无效")?;
    Ok(key_algorithm(key.as_ref())?.to_owned())
}

fn key_algorithm(key: &dyn SigningKey) -> Result<&'static str> {
    let signer = key
        .choose_scheme(&[
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
        ])
        .context("业务私钥须为 ECDSA P-256、P-384 或 RSA")?;
    match signer.scheme() {
        SignatureScheme::ECDSA_NISTP256_SHA256 => Ok("EC256"),
        SignatureScheme::ECDSA_NISTP384_SHA384 => Ok("EC384"),
        SignatureScheme::RSA_PSS_SHA256 => {
            let der = key.public_key().context("无法读取 RSA 公钥")?;
            let (rest, spki) = SubjectPublicKeyInfo::from_der(der.as_ref())
                .map_err(|_| anyhow::anyhow!("RSA 公钥编码无效"))?;
            ensure!(rest.is_empty(), "RSA 公钥含额外数据");
            let PublicKey::RSA(rsa) = spki.parsed().context("RSA 公钥无效")? else {
                anyhow::bail!("业务私钥与 RSA 公钥算法不匹配");
            };
            // DER 正整数可带前导零，按模数首个有效位计算长度，避免把不足整位的密钥向上取整。
            let modulus = rsa.modulus.strip_prefix(&[0]).unwrap_or(rsa.modulus);
            let first = modulus.first().context("RSA 模数为空")?;
            let bits = modulus.len() * 8 - first.leading_zeros() as usize;
            match bits {
                2048 => Ok("RSA2048"),
                3072 => Ok("RSA3072"),
                4096 => Ok("RSA4096"),
                8192 => Ok("RSA8192"),
                _ => anyhow::bail!("业务 RSA 私钥只支持 2048、3072、4096 或 8192 位"),
            }
        }
        _ => anyhow::bail!("业务私钥算法不受支持"),
    }
}

fn generation(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    host: &str,
    additional: Option<&[String]>,
) -> Result<Generation> {
    let provider = business_provider();
    let certificate =
        CertifiedKey::from_der(chain, key, &provider).context("加载业务 HTTPS 证书与私钥")?;
    certificate.keys_match().context("HTTPS 证书与私钥不匹配")?;
    key_algorithm(certificate.key.as_ref())?;
    let chain = &certificate.cert;
    let expires_at = validate_chain(chain, host, additional)?;
    // 代次取自公开证书链 DER，包含各证书长度，私钥摘要不进入可见状态。
    let mut public_chain = Vec::new();
    for certificate in chain {
        let bytes = certificate.as_ref();
        public_chain.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        public_chain.extend_from_slice(bytes);
    }
    let fingerprint = pki::fingerprint(&public_chain);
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

fn validate_chain(
    chain: &[CertificateDer<'_>],
    host: &str,
    additional: Option<&[String]>,
) -> Result<i64> {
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
        ensure!(
            !chain[..index].contains(&chain[index]),
            "HTTPS 证书链存在重复证书"
        );
        ensure!(
            cert.tbs_certificate.signature == cert.signature_algorithm
                && cert.signature_value.unused_bits == 0,
            "HTTPS 证书签名算法或编码无效"
        );
        ensure!(
            [
                OID_SIG_ECDSA_WITH_SHA256,
                OID_SIG_ECDSA_WITH_SHA384,
                OID_PKCS1_SHA256WITHRSA,
                OID_PKCS1_SHA384WITHRSA,
                OID_PKCS1_SHA512WITHRSA,
                OID_PKCS1_RSASSAPSS,
            ]
            .contains(&cert.signature_algorithm.algorithm),
            "业务 HTTPS 证书须使用 ECDSA 或 RSA 签名"
        );
        let validity = cert.validity();
        let expiration = validity.not_after.timestamp();
        ensure!(
            validity.not_before.timestamp() <= now && now < expiration,
            "HTTPS 证书尚未生效或已经过期"
        );
        expires_at = expires_at.min(expiration);
        if index == 0 {
            ensure!(!cert.is_ca(), "业务 HTTPS 叶证书不能是 CA");
            let names = cert
                .subject_alternative_name()?
                .context("HTTPS 证书缺少 SAN")?;
            san::validate(&chain[0], &names.value.general_names, host, additional)?;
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
            child
                .verify_signature(Some(cert.public_key()))
                .context("业务 HTTPS 证书签名校验失败")?;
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
    let last = parsed.last().context("HTTPS 证书链为空")?;
    if last.issuer() == last.subject() {
        last.verify_signature(None)
            .context("HTTPS 自签名证书无效")?;
    } else {
        ensure!(chain.len() > 1, "非自签名业务证书必须附带签发者证书链");
    }
    if chain.len() > 1 {
        // ACME 全链通常省略根证书，链尾只用于检查本次材料的内部签发关系。
        // 是否信任该证书由访问者的信任库决定，上传不会增加系统或设备的信任锚。
        let mut roots = RootCertStore::empty();
        let (issuer, path) = chain.split_last().context("HTTPS 证书链为空")?;
        roots.add(issuer.clone())?;
        verify_server_cert_signed_by_trust_anchor(
            &ParsedCertificate::try_from(&path[0])?,
            &roots,
            &path[1..],
            UnixTime::now(),
            business_provider().signature_verification_algorithms.all,
        )
        .context("业务 HTTPS 证书链不满足服务端用途或签发约束")?;
    }
    Ok(expires_at)
}

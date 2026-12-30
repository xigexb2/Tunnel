//! Tunnel 管理的证书链只接受标准 ML-DSA-87 编码。

use crate::{certificates, key, parse_certificate};
use anyhow::{Result, anyhow, ensure};
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rcgen::{PKCS_ML_DSA_87, PublicKeyData, SignatureAlgorithm, SigningKey};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use x509_parser::{
    certification_request::X509CertificationRequest,
    pem::parse_x509_pem,
    prelude::{FromDer, X509Certificate},
    x509::{AlgorithmIdentifier, SubjectPublicKeyInfo as ParsedPublicKey},
};
use zeroize::Zeroizing;

// RFC 9881 的纯 ML-DSA-87 OID 2.16.840.1.101.3.4.3.19。
const ML_DSA_87_OID: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

fn check_algorithm(algorithm: &AlgorithmIdentifier<'_>) -> Result<()> {
    ensure!(
        algorithm.algorithm.as_bytes() == ML_DSA_87_OID && algorithm.parameters.is_none(),
        "证书与签名算法须为标准 ML-DSA-87"
    );
    Ok(())
}

fn check_public_key(key: &ParsedPublicKey<'_>) -> Result<()> {
    check_algorithm(&key.algorithm)?;
    ensure!(
        key.subject_public_key.unused_bits == 0
            && key.subject_public_key.data.len() == ML_DSA_87_SIGNING.public_key_len(),
        "ML-DSA-87 公钥编码无效"
    );
    Ok(())
}

// rcgen 负责编码证书和 CSR，AWS-LC 负责生成、读取和使用 PKCS #8 私钥。
pub(crate) struct CertificateKey(PqdsaKeyPair);

impl CertificateKey {
    pub(crate) fn new(previous_pem: Option<&str>) -> Result<Self> {
        let key_pair = if let Some(pem) = previous_pem {
            let der = Zeroizing::new(key(pem)?);
            ensure!(
                matches!(*der, PrivateKeyDer::Pkcs8(_)),
                "私钥须使用 PKCS #8"
            );
            PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, der.secret_der())
                .map_err(|_| anyhow!("ML-DSA-87 私钥或算法无效"))?
        } else {
            PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
                .map_err(|_| anyhow!("生成 ML-DSA-87 私钥失败"))?
        };
        Ok(Self(key_pair))
    }

    pub(crate) fn serialize_pem(&self) -> Result<String> {
        let der = self
            .0
            .to_pkcs8v1()
            .map_err(|_| anyhow!("编码 ML-DSA-87 私钥失败"))?;
        Ok(pem_block("PRIVATE KEY", der.as_ref()))
    }
}

impl PublicKeyData for CertificateKey {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ML_DSA_87
    }
}

impl SigningKey for CertificateKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let mut signature = vec![0; ML_DSA_87_SIGNING.signature_len()];
        let length = self
            .0
            .sign(message, &mut signature)
            .map_err(|_| rcgen::Error::RemoteKeyError)?;
        signature.truncate(length);
        Ok(signature)
    }
}

pub(crate) fn pem_block(label: &str, bytes: &[u8]) -> String {
    let mut pem = format!("-----BEGIN {label}-----\n");
    let encoded = Zeroizing::new(STANDARD.encode(bytes));
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("Base64 文本始终为 ASCII"));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

pub(crate) struct CsrPublicKey {
    key: Vec<u8>,
    pub(crate) common_name: Option<String>,
}

impl PublicKeyData for CsrPublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.key
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ML_DSA_87
    }
}

pub(crate) fn csr_public_key(input: &str) -> Result<CsrPublicKey> {
    let input = input.trim();
    ensure!(
        input.len() <= 16 * 1024 && input.starts_with("-----BEGIN CERTIFICATE REQUEST-----"),
        "设备 CSR PEM 格式无效或过大"
    );
    let (trailing, pem) =
        parse_x509_pem(input.as_bytes()).map_err(|_| anyhow!("设备 CSR PEM 解码失败"))?;
    ensure!(
        trailing.iter().all(u8::is_ascii_whitespace) && pem.label == "CERTIFICATE REQUEST",
        "设备 CSR PEM 格式无效"
    );
    let (trailing, csr) = X509CertificationRequest::from_der(&pem.contents)
        .map_err(|_| anyhow!("设备 CSR DER 解码失败"))?;
    let info = &csr.certification_request_info;
    ensure!(
        trailing.is_empty() && info.version.0 == 0 && csr.signature_value.unused_bits == 0,
        "设备 CSR DER 格式无效"
    );
    check_public_key(&info.subject_pki)?;
    check_algorithm(&csr.signature_algorithm)?;
    verify(
        &info.subject_pki,
        info.raw,
        csr.signature_value.data.as_ref(),
    )?;
    // 签名覆盖的通用名只约束设备目标，签发证书的主体、用途和扩展仍由服务端填写。
    let mut names = info.subject.iter_common_name();
    let common_name = names
        .next()
        .filter(|_| names.next().is_none())
        .and_then(|name| name.as_str().ok())
        .map(str::to_owned);
    Ok(CsrPublicKey {
        key: info.subject_pki.subject_public_key.data.to_vec(),
        common_name,
    })
}

fn verify(public_key: &ParsedPublicKey<'_>, message: &[u8], signature: &[u8]) -> Result<()> {
    UnparsedPublicKey::new(&ML_DSA_87, public_key.subject_public_key.data.as_ref())
        .verify(message, signature)
        .map_err(|_| anyhow!("ML-DSA-87 签名校验失败"))
}

pub(crate) fn check_certificate(certificate: &X509Certificate<'_>) -> Result<()> {
    check_public_key(certificate.public_key())?;
    check_algorithm(&certificate.signature_algorithm)?;
    check_algorithm(&certificate.tbs_certificate.signature)?;
    ensure!(
        certificate.signature_value.unused_bits == 0
            && certificate.signature_value.data.len() == ML_DSA_87_SIGNING.signature_len(),
        "ML-DSA-87 证书签名编码无效"
    );
    Ok(())
}

pub(crate) fn verify_signed(
    child: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> Result<()> {
    check_certificate(child)?;
    check_certificate(issuer)?;
    ensure!(
        child.issuer().as_raw() == issuer.subject().as_raw(),
        "证书签发者名称不匹配"
    );
    verify(
        issuer.public_key(),
        child.tbs_certificate.as_ref(),
        child.signature_value.data.as_ref(),
    )
}

/// 核对证书公钥和内外签名标识。证书信任路径由调用者校验。
pub fn validate_pqc_certificate(certificate: &CertificateDer<'_>) -> Result<()> {
    check_certificate(&parse_certificate(certificate.as_ref())?)
}

/// 核对证书链内的每份证书，即使验证库可能跳过未使用的中间证书。
pub fn validate_pqc_chain(chain: &[CertificateDer<'_>]) -> Result<()> {
    ensure!(!chain.is_empty(), "证书链为空");
    chain.iter().try_for_each(validate_pqc_certificate)
}

/// 验证签发者名称与 ML-DSA-87 签名，由调用方判断有效期、用途及信任关系
pub fn verify_pqc_certificate_signature(
    child: &CertificateDer<'_>,
    issuer: &CertificateDer<'_>,
) -> Result<()> {
    verify_signed(
        &parse_certificate(child.as_ref())?,
        &parse_certificate(issuer.as_ref())?,
    )
}

/// 按输入顺序提取证书，并逐张验证 ML-DSA-87 公钥与签名编码
pub fn pqc_certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let chain = certificates(pem)?;
    validate_pqc_chain(&chain)?;
    Ok(chain)
}

/// 读取部署材料中显式钉扎的 ML-DSA-87 信任锚。
pub fn pqc_roots(pem: &str) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for certificate in pqc_certificates(pem)? {
        roots.add(certificate)?;
    }
    Ok(roots)
}

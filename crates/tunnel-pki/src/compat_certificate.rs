//! 生成常规 TLS 入口的自签服务端证书，并将公开证书链规范化为 PEM
//!
//! 创建时间：2026-12-11T22:32:26+08:00
//! 版本：0.0.1
//! 作者：xigexb

use super::{certificates, named, parse_certificate, pqc::pem_block};
use anyhow::{Result, ensure};
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, SerialNumber};
use rustls::pki_types::CertificateDer;
use zeroize::Zeroizing;

/// 生成有效期一年的 ECDSA P-256 自签服务端证书和 PKCS #8 私钥
///
/// 调用方须预先校验 DNS 名称和 IP 地址。公开证书可部署到客户端的信任库。
pub fn generate_compat_server_certificate(
    names: Vec<String>,
) -> Result<(String, Zeroizing<String>)> {
    let primary = names.first().filter(|name| name.len() <= 64);
    let mut params = named(
        primary.map_or("Tunnel Compatibility TLS", String::as_str),
        365,
    );
    params.subject_alt_names = CertificateParams::new(names)?.subject_alt_names;
    ensure!(
        !params.subject_alt_names.is_empty(),
        "服务端证书至少需要一个名称"
    );
    params.serial_number = Some(SerialNumber::from_slice(&rand::random::<[u8; 16]>()));
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let key = Zeroizing::new(KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?);
    let certificate = params.self_signed(&*key)?;
    let private_key = Zeroizing::new(pem_block("PRIVATE KEY", key.serialized_der()));
    Ok((certificate.pem(), private_key))
}

/// 提取 PEM 中的证书，按原始顺序返回经 X.509 结构校验的 DER
pub fn public_certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let chain = certificates(pem)?;
    for certificate in &chain {
        parse_certificate(certificate.as_ref())?;
    }
    Ok(chain)
}

/// 校验 PEM 中的 X.509 证书，按输入顺序输出证书块
///
/// 输出重新编码自证书 DER，以免夹带的其他 PEM 块或文本随公开证书导出。
pub fn public_certificate_pem(pem: &str) -> Result<String> {
    let mut output = String::new();
    for certificate in public_certificates(pem)? {
        output.push_str(&pem_block("CERTIFICATE", certificate.as_ref()));
    }
    Ok(output)
}

/// 从网关的有序证书链提取客户端可使用的信任锚，仅输出重新编码的公开证书。
///
/// 自签网关直接按证书信任。对外部签发的网关，沿实际签名链取最上层提供的 CA。
pub fn public_gateway_trust(pem: &str) -> Result<String> {
    let chain = certificates(pem)?;
    let (leaf, issuers) = chain
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("网关证书链为空"))?;
    let mut anchor = leaf;
    let mut certificate = parse_certificate(leaf)?;
    if issuers.is_empty() {
        ensure!(
            certificate.subject() == certificate.issuer(),
            "网关证书链缺少签发 CA"
        );
        certificate.verify_signature(None)?;
    }
    for der in issuers {
        let issuer = parse_certificate(der)?;
        ensure!(
            issuer.is_ca() && certificate.issuer() == issuer.subject(),
            "网关证书链包含无关证书"
        );
        ensure!(
            issuer
                .key_usage()?
                .is_none_or(|usage| usage.value.key_cert_sign()),
            "网关证书链的签发者缺少签发权限"
        );
        certificate.verify_signature(Some(issuer.public_key()))?;
        anchor = der;
        certificate = issuer;
    }
    Ok(pem_block("CERTIFICATE", anchor.as_ref()))
}

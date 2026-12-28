//! 使用兼容官方 frpc 的证书签发实例身份，并验证导入的证书和私钥。
//!
//! author: xigexb
//! data: 2026-12-12T13:31:32+08:00
//! since: 0.0.2

use crate::{named, parse_certificate, pqc::pem_block, public_certificates};
use anyhow::{Context, Result, ensure};
use rcgen::{
    BasicConstraints, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PublicKeyData,
    SanType, SerialNumber,
};
use rustls::{
    RootCertStore, crypto::aws_lc_rs, pki_types::UnixTime, server::WebPkiClientVerifier,
    sign::CertifiedKey,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

/// 生成专门签发 FRP 实例证书的 P-256 根证书及 PKCS #8 私钥。
pub fn generate_authority() -> Result<(String, Zeroizing<String>)> {
    let key = Zeroizing::new(KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?);
    let mut params = named("Tunnel FRP Client CA", 3650);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.serial_number = Some(SerialNumber::from_slice(&rand::random::<[u8; 16]>()));
    let certificate = params.self_signed(&*key)?;
    Ok((
        certificate.pem(),
        Zeroizing::new(pem_block("PRIVATE KEY", key.serialized_der())),
    ))
}

/// 生成此实例专属私钥并签发客户端叶证书，有效期受签发 CA 限制。
pub fn issue(
    authority_cert: &str,
    authority_key: &str,
    id: &str,
) -> Result<(String, Zeroizing<String>)> {
    let id = Uuid::try_parse(id).context("FRP 客户端 ID 无效")?;
    let certificates = public_certificates(authority_cert)?;
    let [issuer_der] = certificates.as_slice() else {
        anyhow::bail!("托管 FRP 签发 CA 应为单张证书");
    };
    let ca = parse_certificate(issuer_der)?;
    ensure!(
        ca.is_ca() && ca.validity().is_valid(),
        "FRP 签发 CA 无效或已过期"
    );
    ensure!(
        ca.key_usage()?
            .is_none_or(|usage| usage.value.key_cert_sign()),
        "FRP CA 不允许签发证书"
    );
    let signer = Zeroizing::new(KeyPair::from_pem(authority_key)?);
    ensure!(
        signer.subject_public_key_info() == ca.public_key().raw,
        "FRP 签发 CA 与私钥不匹配"
    );
    let issuer = rcgen::Issuer::from_ca_cert_der(issuer_der, &*signer)?;
    let key = Zeroizing::new(KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?);
    let mut params = named(&id.to_string(), 365);
    params.serial_number = Some(SerialNumber::from_slice(&rand::random::<[u8; 16]>()));
    params.subject_alt_names = vec![SanType::URI(id.urn().to_string().try_into()?)];
    params.use_authority_key_identifier_extension = true;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.not_before = params
        .not_before
        .max(ca.validity().not_before.to_datetime());
    params.not_after = params.not_after.min(ca.validity().not_after.to_datetime());
    let certificate = params.signed_by(&*key, &issuer)?;
    Ok((
        certificate.pem(),
        Zeroizing::new(pem_block("PRIVATE KEY", key.serialized_der())),
    ))
}

/// 返回握手及设备登记共用的 SHA-256 叶证书指纹，使用小写十六进制编码。
pub fn fingerprint(leaf: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(&Sha256::digest(leaf))
}

/// 复核客户端证书链、有效期、认证用途及私钥归属，返回可绑定到实例的指纹。
pub fn validate(cert_chain: &str, key: &str, roots: &str) -> Result<String> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut root_store = RootCertStore::empty();
    for root in public_certificates(roots)? {
        root_store.add(root)?;
    }
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider.clone())
            .build()?;
    let chain = public_certificates(cert_chain)?;
    let (leaf, intermediates) = chain.split_first().context("FRP 客户端证书为空")?;
    verifier
        .verify_client_cert(leaf, intermediates, UnixTime::now())
        .context("FRP 实例证书未通过客户端证书链校验")?;
    let result = fingerprint(leaf);
    let mut pem = key.as_bytes();
    let private_key = rustls_pemfile::private_key(&mut pem)?.context("缺少 FRP 客户端私钥")?;
    ensure!(
        rustls_pemfile::private_key(&mut pem)?.is_none(),
        "FRP 实例只能导入一个私钥"
    );
    let signing_key = provider.key_provider.load_private_key(private_key)?;
    CertifiedKey::new(chain, signing_key)
        .keys_match()
        .context("FRP 实例证书与私钥不匹配")?;
    Ok(result)
}

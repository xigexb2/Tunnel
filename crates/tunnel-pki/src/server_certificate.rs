//! TLS 服务端身份的证书信息和信任验证

use super::{
    Identity, fingerprint, now, parse_certificate, pqc_certificates, pqc_provider, pqc_roots,
};
use anyhow::{Context, Result, ensure};
use rustls::{
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use serde::Serialize;
use std::{sync::Arc, time::Duration};

/// 已按信任链和主机名验证的网关叶证书元数据
#[derive(Clone, Serialize)]
pub struct ServerCertificate {
    /// 服务端叶证书 DER 的 SHA-256 指纹
    pub generation: String,
    pub host: String,
    /// 证书生效时间，使用 Unix 秒
    pub not_before: i64,
    /// 证书到期时间，使用 Unix 秒
    pub expires_at: i64,
}

/// 核对本地 TLS 1.3 服务端叶证书的时间和用途。证书链与名称由握手对端验证。
pub fn validate_server_leaf(leaf: &CertificateDer<'_>) -> Result<i64> {
    let certificate = parse_certificate(leaf.as_ref()).context("TLS 服务端叶证书无效")?;
    let validity = certificate.validity();
    let expires = validity.not_after.timestamp();
    let current = now();
    ensure!(
        validity.not_before.timestamp() <= current && current < expires,
        "TLS 服务端证书不在有效期内"
    );
    ensure!(
        certificate
            .extended_key_usage()?
            .is_none_or(|usage| usage.value.server_auth || usage.value.any)
            && certificate
                .key_usage()?
                .is_none_or(|usage| usage.value.digital_signature()),
        "证书用途不允许 TLS 1.3 服务端握手"
    );
    Ok(expires)
}

/// 验证服务端用途、主机名、信任链和有效期，返回由证书计算的代次和时间
///
/// 安装握手身份时还需由 TLS 配置核对私钥与叶证书的对应关系
pub fn verify_server(root: &str, host: &str, identity: &Identity) -> Result<ServerCertificate> {
    verify_server_at(root, host, identity, now())
}

/// 在指定 Unix 秒验证磁盘证书代次，监听器安装证书时仍需校验当前有效期
pub fn verify_server_at(
    root: &str,
    host: &str,
    identity: &Identity,
    at: i64,
) -> Result<ServerCertificate> {
    let chain = pqc_certificates(&identity.chain)?;
    let (leaf, intermediates) = chain.split_first().context("缺少网关叶证书")?;
    let name = ServerName::try_from(host.to_owned()).context("网关主机名无效")?;
    WebPkiServerVerifier::builder_with_provider(Arc::new(pqc_roots(root)?), pqc_provider())
        .build()?
        .verify_server_cert(
            leaf,
            intermediates,
            &name,
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(at.try_into()?)),
        )?;
    let cert = parse_certificate(leaf.as_ref()).context("网关叶证书无效")?;
    let expires_at = cert.validity().not_after.timestamp();
    ensure!(
        expires_at == identity.expires_at,
        "网关证书记录有效期与证书不一致"
    );
    Ok(ServerCertificate {
        generation: fingerprint(leaf.as_ref()),
        host: host.to_owned(),
        not_before: cert.validity().not_before.timestamp(),
        expires_at,
    })
}

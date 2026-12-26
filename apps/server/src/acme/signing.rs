//! 生成 ACME finalize_csr 所需的站点 CSR 和私钥。

use aws_lc_rs::{
    encoding::{AsDer, Pkcs8V1Der},
    rsa::{KeyPair as RsaKeyPair, KeySize},
};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384, PKCS_RSA_SHA256, RsaKeySize,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use tunnel_management::acme::IssueError;
use zeroize::Zeroizing;

/// 按策略生成或载入站点私钥，并为同一组 SAN 生成 ACME CSR。
pub(super) fn signing_request(
    names: &[String],
    algorithm: &str,
    omit_common_name: bool,
    private_key_pem: Option<Zeroizing<String>>,
) -> Result<(Vec<u8>, Zeroizing<String>), IssueError> {
    let (key, pem) = match private_key_pem {
        Some(pem) => (
            KeyPair::from_pem(pem.as_str()).map_err(|_| IssueError::Credential)?,
            pem,
        ),
        None => {
            let key = if algorithm == "RSA8192" {
                generate_rsa8192()?
            } else {
                let signature = match algorithm {
                    "EC256" => &PKCS_ECDSA_P256_SHA256,
                    "EC384" => &PKCS_ECDSA_P384_SHA384,
                    "RSA2048" | "RSA3072" | "RSA4096" => &PKCS_RSA_SHA256,
                    _ => return Err(IssueError::Credential),
                };
                match algorithm {
                    "RSA3072" => KeyPair::generate_rsa_for(signature, RsaKeySize::_3072),
                    "RSA4096" => KeyPair::generate_rsa_for(signature, RsaKeySize::_4096),
                    _ => KeyPair::generate_for(signature),
                }
                .map_err(|_| IssueError::Certificate)?
            };
            let pem = Zeroizing::new(key.serialize_pem());
            (key, pem)
        }
    };
    let mut params =
        CertificateParams::new(names.to_owned()).map_err(|_| IssueError::Certificate)?;
    let mut distinguished_name = DistinguishedName::new();
    if !omit_common_name {
        let common_name = names.first().ok_or(IssueError::Credential)?;
        distinguished_name.push(DnType::CommonName, common_name);
    }
    params.distinguished_name = distinguished_name;
    let csr = params
        .serialize_request(&key)
        .map_err(|_| IssueError::Certificate)?;
    Ok((csr.der().to_vec(), pem))
}

/// 使用 aws-lc-rs 直接生成 8192 位 RSA 私钥，再交给 rcgen 生成 CSR。
/// rcgen 的便捷生成枚举只暴露到 4096 位，底层 aws-lc-rs 可以安全支持 8192 位。
fn generate_rsa8192() -> Result<KeyPair, IssueError> {
    let generated = RsaKeyPair::generate(KeySize::Rsa8192).map_err(|_| IssueError::Certificate)?;
    let der = AsDer::<Pkcs8V1Der>::as_der(&generated).map_err(|_| IssueError::Certificate)?;
    let private_key = PrivatePkcs8KeyDer::from(der.as_ref());
    KeyPair::from_pkcs8_der_and_sign_algo(&private_key, &PKCS_RSA_SHA256)
        .map_err(|_| IssueError::Certificate)
}

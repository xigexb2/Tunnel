//! 生成 ACME finalize_csr 所需的站点 CSR 和私钥。

use rcgen::{
    CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384, PKCS_RSA_SHA256, RsaKeySize,
};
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
            let signature = match algorithm {
                "EC256" => &PKCS_ECDSA_P256_SHA256,
                "EC384" => &PKCS_ECDSA_P384_SHA384,
                "RSA2048" | "RSA3072" | "RSA4096" => &PKCS_RSA_SHA256,
                _ => return Err(IssueError::Credential),
            };
            let key = match algorithm {
                "RSA3072" => KeyPair::generate_rsa_for(signature, RsaKeySize::_3072),
                "RSA4096" => KeyPair::generate_rsa_for(signature, RsaKeySize::_4096),
                _ => KeyPair::generate_for(signature),
            }
            .map_err(|_| IssueError::Certificate)?;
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

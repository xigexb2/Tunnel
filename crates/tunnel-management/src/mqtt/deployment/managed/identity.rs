//! 校验并持久化 Broker 双向 TLS 凭据，私钥加密保存。

use super::InvalidProfile;
use crate::mqtt_deployment::export;
use anyhow::{Result, ensure};
use data_encoding::BASE64;
use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use tunnel_gateway::MqttClientTlsIdentity;
use tunnel_storage::DeviceKeyCipher;
use zeroize::Zeroizing;

const MAX_CERT_PEM: usize = 32 * 1024;
const MAX_KEY_PEM: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct IdentityForm {
    cert_pem: Zeroizing<String>,
    key_pem: Zeroizing<String>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredIdentity {
    cert_pem: String,
    sealed_key_pem: String,
}

impl StoredIdentity {
    pub(super) fn new(
        form: IdentityForm,
        cipher: &DeviceKeyCipher,
        profile: &str,
        credential: &str,
    ) -> Result<Self> {
        let invalid = || {
            InvalidProfile(
                "请提供匹配的 ML-DSA-65 Broker 客户端证书链和未加密 PKCS #8 私钥，分别最多 32 KiB 和 16 KiB",
            )
        };
        ensure!(
            form.cert_pem.len() <= MAX_CERT_PEM && form.key_pem.len() <= MAX_KEY_PEM,
            invalid()
        );
        let certificate = export::normalize_pqc_pem(&form.cert_pem).map_err(|_| invalid())?;
        let key = PrivateKeyDer::from_pem_slice(form.key_pem.as_bytes()).map_err(|_| invalid())?;
        let canonical = key_pem(&key).map_err(|_| invalid())?;
        ensure!(
            certificate.len() <= MAX_CERT_PEM && canonical.len() <= MAX_KEY_PEM,
            invalid()
        );
        let identity =
            MqttClientTlsIdentity::new(certificate.to_vec(), canonical).map_err(|_| invalid())?;
        Ok(Self {
            cert_pem: String::from_utf8(identity.certificate().to_vec())?,
            sealed_key_pem: cipher.seal_mqtt_private_key(
                profile,
                credential,
                identity.private_key(),
            )?,
        })
    }

    pub(super) fn open(
        &self,
        cipher: &DeviceKeyCipher,
        profile: &str,
        credential: &str,
    ) -> Result<MqttClientTlsIdentity> {
        let key = cipher.open_mqtt_private_key(profile, credential, &self.sealed_key_pem)?;
        MqttClientTlsIdentity::new(self.cert_pem.as_bytes().to_vec(), key).map_err(|_| {
            InvalidProfile("MQTT Broker 客户端须提供匹配的 ML-DSA-65 证书及私钥").into()
        })
    }
}

fn key_pem(key: &PrivateKeyDer<'_>) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        matches!(key, PrivateKeyDer::Pkcs8(_)),
        "MQTT 私钥须为 PKCS #8"
    );
    let encoded = Zeroizing::new(BASE64.encode(key.secret_der()));
    let mut pem = Zeroizing::new(Vec::with_capacity(encoded.len() + 128));
    pem.extend_from_slice(b"-----BEGIN PRIVATE KEY-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        pem.extend_from_slice(chunk);
        pem.push(b'\n');
    }
    pem.extend_from_slice(b"-----END PRIVATE KEY-----\n");
    Ok(pem)
}

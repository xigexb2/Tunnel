//! 校验并持久化 Broker 双向 TLS 凭据，私钥加密保存。

use super::InvalidProfile;
use crate::mqtt_deployment::export;
use anyhow::{Result, ensure};
use data_encoding::BASE64;
use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use tunnel_gateway::{MqttBrokerSecurity, MqttClientTlsIdentity};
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
        security: MqttBrokerSecurity,
        cipher: &DeviceKeyCipher,
        profile: &str,
        credential: &str,
    ) -> Result<Self> {
        let invalid = || identity_error(security);
        ensure!(
            form.cert_pem.len() <= MAX_CERT_PEM && form.key_pem.len() <= MAX_KEY_PEM,
            invalid()
        );
        let identity = prepare_identity(security, &form.cert_pem, form.key_pem.as_bytes())?;
        Self::seal(&identity, cipher, profile, credential)
    }

    pub(super) fn seal(
        identity: &MqttClientTlsIdentity,
        cipher: &DeviceKeyCipher,
        profile: &str,
        credential: &str,
    ) -> Result<Self> {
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
        security: MqttBrokerSecurity,
        cipher: &DeviceKeyCipher,
        profile: &str,
        credential: &str,
    ) -> Result<MqttClientTlsIdentity> {
        let key = cipher.open_mqtt_private_key(profile, credential, &self.sealed_key_pem)?;
        MqttClientTlsIdentity::new(security, self.cert_pem.as_bytes().to_vec(), key)
            .map_err(|_| identity_error(security).into())
    }
}

fn identity_error(security: MqttBrokerSecurity) -> InvalidProfile {
    InvalidProfile(match security {
        MqttBrokerSecurity::Plain => "明文 MQTT 不支持 Broker 客户端证书及私钥",
        MqttBrokerSecurity::Tls => {
            "请提供匹配的常规 TLS 客户端证书链和未加密私钥，分别最多 32 KiB 和 16 KiB"
        }
        MqttBrokerSecurity::Pqc => {
            "请提供匹配的 ML-DSA-87 客户端证书链和未加密 PKCS #8 私钥，分别最多 32 KiB 和 16 KiB"
        }
    })
}

/// 管理表单与部署文件共用相同的证书和私钥规范化规则。
pub(in crate::mqtt_deployment) fn prepare_identity(
    security: MqttBrokerSecurity,
    certificate: &str,
    private_key: &[u8],
) -> Result<MqttClientTlsIdentity> {
    let invalid = || identity_error(security);
    ensure!(
        security != MqttBrokerSecurity::Plain && private_key.len() <= MAX_KEY_PEM,
        invalid()
    );
    let certificate =
        export::normalize_certificates(certificate, MAX_CERT_PEM).map_err(|_| invalid())?;
    let key = Zeroizing::new(PrivateKeyDer::from_pem_slice(private_key).map_err(|_| invalid())?);
    let label = match &*key {
        PrivateKeyDer::Pkcs8(_) => "PRIVATE KEY",
        PrivateKeyDer::Pkcs1(_) if security == MqttBrokerSecurity::Tls => "RSA PRIVATE KEY",
        PrivateKeyDer::Sec1(_) if security == MqttBrokerSecurity::Tls => "EC PRIVATE KEY",
        _ => return Err(invalid().into()),
    };
    let encoded = Zeroizing::new(BASE64.encode(key.secret_der()));
    let mut pem = Zeroizing::new(Vec::with_capacity(encoded.len() + 128));
    pem.extend_from_slice(format!("-----BEGIN {label}-----\n").as_bytes());
    for chunk in encoded.as_bytes().chunks(64) {
        pem.extend_from_slice(chunk);
        pem.push(b'\n');
    }
    pem.extend_from_slice(format!("-----END {label}-----\n").as_bytes());
    ensure!(pem.len() <= MAX_KEY_PEM, invalid());
    MqttClientTlsIdentity::new(security, certificate.to_vec(), pem).map_err(|_| invalid().into())
}

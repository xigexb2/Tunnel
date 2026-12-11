//! 中微子入口的可管理设置、提供端凭据和业务映射

use super::{MAX_CERTIFICATE_PEM_BYTES, SecretUpdate, normalize_certificate, validate_material};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::SocketAddr;
pub use tunnel_gateway::neutrino::{NeutrinoMapping, NeutrinoProtocol};
use zeroize::Zeroizing;

/// 当前中微子入口设置，凭据由应用传给认证器
#[derive(Deserialize, Serialize)]
pub struct NeutrinoSettings {
    pub revision: u64,
    pub enabled: bool,
    pub plain_listen: SocketAddr,
    pub tls_listen: Option<SocketAddr>,
    pub mappings: Vec<NeutrinoMapping>,
    pub credentials: Option<Vec<NeutrinoCredential>>,
    pub tls_cert_pem: Option<Zeroizing<String>>,
    pub tls_key_pem: Option<Zeroizing<String>>,
}

/// 单个 license 与其客户端标识及 Tunnel 提供端的绑定
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NeutrinoCredential {
    pub license_key: Zeroizing<String>,
    pub client_id: String,
    pub provider_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NeutrinoUpdate {
    pub(super) revision: u64,
    enabled: bool,
    plain_listen: SocketAddr,
    tls_listen: Option<SocketAddr>,
    mappings: Vec<NeutrinoMapping>,
    #[serde(default)]
    credentials: SecretUpdate<Vec<NeutrinoCredential>>,
    #[serde(default)]
    tls_cert_pem: SecretUpdate<Zeroizing<String>>,
    #[serde(default)]
    tls_key_pem: SecretUpdate<Zeroizing<String>>,
}

impl Default for NeutrinoSettings {
    fn default() -> Self {
        Self {
            revision: 0,
            enabled: false,
            plain_listen: SocketAddr::from(([0, 0, 0, 0], 9655)),
            tls_listen: None,
            mappings: Vec::new(),
            credentials: None,
            tls_cert_pem: None,
            tls_key_pem: None,
        }
    }
}

impl NeutrinoSettings {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            self.plain_listen.port() != 0
                && self.tls_listen.is_none_or(|address| address.port() != 0),
            "中微子入口端口须为 1 至 65535"
        );
        ensure!(self.mappings.len() <= 512, "中微子映射最多为 512 项");
        validate_material(
            &self.tls_cert_pem,
            MAX_CERTIFICATE_PEM_BYTES,
            "中微子 TLS 证书链长度无效",
        )?;
        validate_material(&self.tls_key_pem, 64 * 1024, "中微子 TLS 私钥长度无效")?;
        ensure!(
            self.tls_cert_pem.is_some() == self.tls_key_pem.is_some()
                && (self.tls_listen.is_none() || self.tls_cert_pem.is_some()),
            "中微子 TLS 需要同时配置证书链和私钥"
        );
        ensure!(
            !self.enabled
                || self
                    .credentials
                    .as_ref()
                    .is_some_and(|rows| !rows.is_empty()),
            "启用中微子入口需要配置凭据"
        );
        if let Some(rows) = &self.credentials {
            ensure!(
                !rows.is_empty() && rows.len() <= 1024,
                "中微子凭据须为 1 至 1024 项"
            );
            for row in rows {
                ensure!(
                    credential_field(&row.license_key, false)
                        && credential_field(&row.client_id, true)
                        && credential_field(&row.provider_id, false),
                    "中微子凭据字段格式无效"
                );
            }
        }
        Ok(())
    }

    pub(super) fn normalize_public_material(&mut self) -> Result<()> {
        normalize_certificate(&mut self.tls_cert_pem)
    }

    pub(super) fn view(&self) -> Value {
        json!({
            "revision": self.revision,
            "enabled": self.enabled,
            "plain_listen": self.plain_listen,
            "tls_listen": self.tls_listen,
            "mappings": self.mappings,
            "credentials_configured": self.credentials.is_some(),
            "tls_cert_pem_configured": self.tls_cert_pem.is_some(),
            "tls_key_pem_configured": self.tls_key_pem.is_some(),
        })
    }

    pub(super) fn reveal(&self) -> Value {
        json!({
            "revision": self.revision,
            "credentials": self.credentials,
            "tls_cert_pem": self.tls_cert_pem,
        })
    }
}

impl NeutrinoUpdate {
    pub(super) fn apply(self, current: NeutrinoSettings, revision: u64) -> NeutrinoSettings {
        NeutrinoSettings {
            revision,
            enabled: self.enabled,
            plain_listen: self.plain_listen,
            tls_listen: self.tls_listen,
            mappings: self.mappings,
            credentials: self.credentials.apply(current.credentials),
            tls_cert_pem: self.tls_cert_pem.apply(current.tls_cert_pem),
            tls_key_pem: self.tls_key_pem.apply(current.tls_key_pem),
        }
    }
}

fn credential_field(value: &str, empty_allowed: bool) -> bool {
    (empty_allowed || !value.is_empty())
        && value.len() <= 256
        && value.trim() == value
        && !value.chars().any(|ch| ch == ',' || ch.is_control())
}

//! 从持久化配置生成可用的 Broker 中继和凭据。

use super::{Document, InvalidProfile, MAX_CLIENTS, MAX_PROFILES, StoredCredential};
use crate::mqtt_deployment::{Credential, MqttBrokerSecurity, Profile, Profiles, export};
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeMap, sync::Arc};
use tunnel_storage::DeviceKeyCipher;
use uuid::Uuid;

/// 恢复内存中可连接和导出的中继配置，并保留部署记录的只读来源标记。
pub(super) fn materialize(saved: &Document, cipher: &DeviceKeyCipher) -> Result<Profiles> {
    ensure!(
        saved.values().filter(|entry| entry.profile.managed).count() <= MAX_PROFILES,
        InvalidProfile("MQTT 中继最多保存 128 个")
    );
    let mut profiles = Profiles::new();
    for (id, entry) in saved {
        let profile = &entry.profile;
        ensure!(
            !profile.managed || Uuid::parse_str(id).is_ok(),
            "MQTT 中继标识无效"
        );
        ensure!(
            !profile.managed || profile.clients.len() <= MAX_CLIENTS,
            "每个中继最多配置 32 个独立客户端账号"
        );
        let ca_inline = profile
            .ca_pem
            .as_deref()
            .map(|pem| {
                export::normalize_ca(pem, profile.security)
                    .map_err(|_| super::ca_error(profile.security))
            })
            .transpose()
            .with_context(|| format!("MQTT 中继 {id} 的 Broker CA 无效"))?
            .map(|pem| Arc::from(pem.as_slice()));
        ensure!(
            !profile.enabled || profile.security != MqttBrokerSecurity::Pqc || ca_inline.is_some(),
            InvalidProfile("启用 MQTT 中继须提供有效的 ML-DSA-87 Broker CA 证书")
        );
        let server = profile
            .server
            .open(profile.security, cipher, id, "server")
            .with_context(|| format!("读取 MQTT 中继 {id} 的服务端凭据"))?;
        let mut clients = BTreeMap::new();
        for (reference, credential) in &profile.clients {
            ensure!(
                tunnel_storage::valid_mqtt_identifier(reference),
                "独立认证引用无效"
            );
            clients.insert(
                reference.clone(),
                credential
                    .open(profile.security, cipher, id, &format!("client:{reference}"))
                    .with_context(|| format!("读取 MQTT 中继 {id} 的独立客户端凭据"))?,
            );
        }
        let profile = Profile {
            security: profile.security,
            owner: profile.owner.clone(),
            label: profile.label.clone(),
            host: profile.host.clone(),
            port: profile.port,
            namespace: profile.namespace.clone(),
            server_name: profile.server_name.clone(),
            enabled: profile.enabled,
            allow_shared: profile.allow_shared,
            ca_pem: None,
            ca_inline,
            server,
            clients,
            managed: profile.managed,
        };
        profiles.insert(id.clone(), Arc::new(profile));
    }
    Ok(profiles)
}

impl StoredCredential {
    fn open(
        &self,
        security: MqttBrokerSecurity,
        cipher: &DeviceKeyCipher,
        profile: &str,
        reference: &str,
    ) -> Result<Credential> {
        let password = cipher.open_mqtt_password(profile, reference, &self.sealed_password)?;
        let tls_identity = self
            .tls_identity
            .as_ref()
            .map(|identity| {
                identity
                    .open(security, cipher, profile, reference)
                    .map(Arc::new)
            })
            .transpose()?;
        Ok(Credential {
            username: self.username.clone(),
            password_file: None,
            client_cert_pem: None,
            client_key_pem: None,
            password_inline: Some(Arc::new(password)),
            has_tls_identity: tls_identity.is_some(),
            tls_identity,
        })
    }
}

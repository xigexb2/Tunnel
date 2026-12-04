//! 从持久化配置生成可用的 Broker 中继和凭据。

use super::{Document, InvalidProfile, MAX_CLIENTS, MAX_PROFILES, StoredCredential};
use crate::mqtt_deployment::{Credential, Profile, Profiles, export};
use anyhow::{Result, ensure};
use std::{collections::BTreeMap, sync::Arc};
use tunnel_storage::DeviceKeyCipher;
use uuid::Uuid;

pub(super) fn materialize(
    legacy: &Profiles,
    saved: &Document,
    cipher: &DeviceKeyCipher,
    edited: Option<&str>,
) -> Result<Profiles> {
    ensure!(
        saved.len() <= MAX_PROFILES,
        InvalidProfile("MQTT 中继最多保存 128 个")
    );
    let mut profiles = legacy.clone();
    for (id, profile) in saved {
        ensure!(Uuid::parse_str(id).is_ok(), "MQTT 中继标识无效");
        ensure!(
            profile.clients.len() <= MAX_CLIENTS,
            "每个中继最多配置 32 个独立客户端账号"
        );
        let server = profile.server.open(cipher, id, "server")?;
        let mut clients = BTreeMap::new();
        for (reference, credential) in &profile.clients {
            ensure!(
                tunnel_storage::valid_mqtt_identifier(reference),
                "独立认证引用无效"
            );
            clients.insert(
                reference.clone(),
                credential.open(cipher, id, &format!("client:{reference}"))?,
            );
        }
        let ca_inline = profile
            .ca_pem
            .as_deref()
            .and_then(|pem| export::normalize_pqc_pem(pem).ok())
            .map(|pem| Arc::from(pem.as_slice()));
        let usable_identities = identity_usable(&server) && clients.values().all(identity_usable);
        if edited == Some(id.as_str()) && profile.enabled {
            ensure!(
                ca_inline.is_some(),
                InvalidProfile("启用 MQTT 中继须提供有效的 ML-DSA-65 Broker CA 证书")
            );
            ensure!(
                usable_identities,
                InvalidProfile("请替换或移除现有的非 ML-DSA-65 Broker 客户端证书及私钥")
            );
        }
        // 保留旧配置供管理端编辑，只有具备有效 PQC 材料的中继才能进入连接目录。
        let enabled = profile.enabled && ca_inline.is_some() && usable_identities;
        let profile = Profile {
            owner: profile.owner.clone(),
            label: profile.label.clone(),
            host: profile.host.clone(),
            port: profile.port,
            namespace: profile.namespace.clone(),
            server_name: profile.server_name.clone(),
            enabled,
            allow_shared: profile.allow_shared,
            ca_pem: None,
            ca_inline,
            server,
            clients,
            managed: true,
        };
        ensure!(
            profiles.insert(id.clone(), Arc::new(profile)).is_none(),
            "MQTT 中继标识已被部署配置占用"
        );
    }
    Ok(profiles)
}

fn identity_usable(credential: &Credential) -> bool {
    !credential.has_tls_identity || credential.tls_identity.is_some()
}

impl StoredCredential {
    fn open(&self, cipher: &DeviceKeyCipher, profile: &str, reference: &str) -> Result<Credential> {
        let password = cipher.open_mqtt_password(profile, reference, &self.sealed_password)?;
        let tls_identity = match &self.tls_identity {
            Some(identity) => identity.open(cipher, profile, reference)?.map(Arc::new),
            None => None,
        };
        Ok(Credential {
            username: self.username.clone(),
            password_file: None,
            password_inline: Some(Arc::new(password)),
            has_tls_identity: self.tls_identity.is_some(),
            tls_identity,
        })
    }
}

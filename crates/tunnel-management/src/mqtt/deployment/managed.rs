//! 持久化并热更新控制台管理的 MQTT 中继资源。

use super::{Credential, MqttDeploymentProfiles, Profile, Profiles, export};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, PoisonError},
};
use tokio::sync::{Mutex, OwnedRwLockWriteGuard};
use tunnel_storage::DeviceKeyCipher;
use uuid::Uuid;
use zeroize::Zeroizing;

#[path = "managed/identity.rs"]
mod identity;
#[path = "managed/store_io.rs"]
mod store_io;

use identity::{IdentityForm, StoredIdentity};
use store_io::{Document, StoredCredential, StoredProfile};

const MAX_PROFILES: usize = 128;
const MAX_CLIENTS: usize = 32;

#[derive(Debug)]
pub(super) struct InvalidProfile(pub &'static str);

impl std::fmt::Display for InvalidProfile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for InvalidProfile {}

pub(super) struct Store {
    legacy: Arc<Profiles>,
    cipher: Arc<DeviceKeyCipher>,
    path: PathBuf,
    document: Mutex<Document>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Form {
    label: String,
    host: String,
    port: u16,
    namespace: String,
    server_name: String,
    enabled: bool,
    allow_shared: bool,
    #[serde(default, deserialize_with = "nullable")]
    ca_pem: Option<Option<String>>,
    server: CredentialForm,
    #[serde(default)]
    clients: Vec<ClientForm>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialForm {
    username: String,
    password: Option<Zeroizing<String>>,
    #[serde(default, deserialize_with = "nullable")]
    tls_identity: Option<Option<IdentityForm>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientForm {
    r#ref: String,
    username: String,
    password: Option<Zeroizing<String>>,
    #[serde(default, deserialize_with = "nullable")]
    tls_identity: Option<Option<IdentityForm>>,
}

impl Form {
    pub(super) fn preserves_access(&self, current: &Profile) -> bool {
        (self.allow_shared || !current.allow_shared)
            && current.clients.keys().all(|reference| {
                self.clients
                    .iter()
                    .any(|credential| &credential.r#ref == reference)
            })
    }
}

fn nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::deserialize(deserializer).map(Some)
}

impl MqttDeploymentProfiles {
    pub async fn open(
        data: &Path,
        legacy: Option<&Path>,
        cipher: Arc<DeviceKeyCipher>,
    ) -> Result<Self> {
        let legacy = legacy.map(Path::to_path_buf);
        let path = data.join("mqtt-relays.json");
        tokio::task::spawn_blocking(move || {
            let mut profiles = legacy
                .as_deref()
                .map(Self::load)
                .transpose()?
                .unwrap_or_default();
            let document = store_io::read(&path)?;
            let legacy = profiles.snapshot();
            let active = materialize(&legacy, &document, &cipher)?;
            let catalog = Self::catalog_for(&active)?;
            profiles.publish(active, catalog);
            profiles.managed = Some(Arc::new(Store {
                legacy,
                cipher,
                path,
                document: Mutex::new(document),
            }));
            Ok(profiles)
        })
        .await?
    }

    pub(super) async fn save(
        &self,
        id: String,
        owner: String,
        form: Option<Form>,
        gate: OwnedRwLockWriteGuard<()>,
    ) -> Result<Option<Arc<Profile>>> {
        let store = self.managed.clone().context("MQTT 中继配置目录未启用")?;
        let current = self.clone();
        // 发起持久化后持续完成内存发布，HTTP 请求断开不会中止已开始的更新。
        tokio::spawn(async move {
            let _gate = gate;
            let mut lock = store.document.lock().await;
            let mut next = lock.clone();
            if let Some(form) = form {
                let old = next.get(&id);
                let profile = profile_from_form(&id, &owner, form, old, &store.cipher)?;
                next.insert(id.clone(), profile);
            } else {
                next.remove(&id);
            }
            let path = store.path.clone();
            let legacy = store.legacy.clone();
            let cipher = store.cipher.clone();
            let (next, active, catalog) = tokio::task::spawn_blocking(move || {
                let active = materialize(&legacy, &next, &cipher)?;
                let catalog = Self::catalog_for(&active)?;
                store_io::write(&path, &next)?;
                Ok::<_, anyhow::Error>((next, active, catalog))
            })
            .await??;
            let profile = active.get(&id).cloned();
            current.publish(active, catalog);
            *lock = next;
            Ok(profile)
        })
        .await?
    }

    pub(super) fn publish(&self, active: Profiles, catalog: super::MqttProfiles) {
        *self.enabled.write().unwrap_or_else(PoisonError::into_inner) = active
            .iter()
            .filter(|(_, profile)| profile.enabled)
            .map(|(id, _)| id.clone())
            .collect();
        *self
            .profiles
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(active);
        self.catalog.replace(catalog);
        self.changed.notify_one();
    }
}

fn profile_from_form(
    id: &str,
    owner: &str,
    form: Form,
    old: Option<&StoredProfile>,
    cipher: &DeviceKeyCipher,
) -> Result<StoredProfile> {
    let label = form.label.trim().to_owned();
    let host = form.host.trim().to_owned();
    let namespace = form.namespace.trim().to_owned();
    let server_name = form.server_name.trim().to_owned();
    ensure!(
        (1..=60).contains(&label.chars().count()) && !label.chars().any(char::is_control),
        InvalidProfile("中继名称须填写 1 至 60 个字符")
    );
    ensure!(
        super::ServerName::try_from(host.as_str()).is_ok() && form.port != 0,
        InvalidProfile("请填写有效的 Broker 主机和端口")
    );
    ensure!(
        super::valid_segment(&namespace),
        InvalidProfile("主题命名空间须填写 1 至 80 个字母、数字、连字符或下划线")
    );
    ensure!(
        super::ServerName::try_from(server_name.as_str()).is_ok(),
        InvalidProfile("请填写有效的 Tunnel TLS 服务名")
    );
    ensure!(
        form.clients.len() <= MAX_CLIENTS,
        InvalidProfile("每个中继最多配置 32 个独立客户端账号")
    );
    let mut clients = BTreeMap::new();
    for client in form.clients {
        ensure!(
            tunnel_storage::valid_mqtt_identifier(&client.r#ref),
            InvalidProfile("独立认证引用须填写 1 至 80 个小写字母、数字、连字符或下划线")
        );
        let previous = old.and_then(|profile| profile.clients.get(&client.r#ref));
        let credential = store_credential(
            cipher,
            id,
            &format!("client:{}", client.r#ref),
            CredentialForm {
                username: client.username,
                password: client.password,
                tls_identity: client.tls_identity,
            },
            previous,
        )?;
        ensure!(
            clients.insert(client.r#ref, credential).is_none(),
            InvalidProfile("独立认证引用重复")
        );
    }
    let ca_pem = match form.ca_pem {
        None => old.and_then(|profile| profile.ca_pem.clone()),
        Some(None) => None,
        Some(Some(pem)) => Some(String::from_utf8(
            export::normalize_ca(&pem)
                .map_err(|_| InvalidProfile("请填写有效的 Broker CA 证书，最大 128 KiB"))?
                .to_vec(),
        )?),
    };
    Ok(StoredProfile {
        owner: owner.to_owned(),
        label,
        host,
        port: form.port,
        namespace,
        server_name,
        enabled: form.enabled,
        allow_shared: form.allow_shared,
        ca_pem,
        clients,
        server: store_credential(
            cipher,
            id,
            "server",
            form.server,
            old.map(|profile| &profile.server),
        )?,
    })
}

fn store_credential(
    cipher: &DeviceKeyCipher,
    id: &str,
    reference: &str,
    form: CredentialForm,
    old: Option<&StoredCredential>,
) -> Result<StoredCredential> {
    let username = form.username.trim().to_owned();
    ensure!(
        !username.is_empty() && username.len() <= 256 && !username.chars().any(char::is_control),
        InvalidProfile("请填写有效的 MQTT 账号名称")
    );
    let sealed_password = match form.password.as_ref().filter(|value| !value.is_empty()) {
        Some(password) => {
            ensure!(
                password.len() <= super::MAX_PASSWORD_BYTES
                    && !password.chars().any(char::is_control),
                InvalidProfile("MQTT 密码最多 1024 字节且不能包含控制字符")
            );
            cipher.seal_mqtt_password(id, reference, password)?
        }
        None => old
            .filter(|previous| previous.username == username)
            .map(|previous| previous.sealed_password.clone())
            .ok_or(InvalidProfile("新增或更换 MQTT 账号时需填写密码"))?,
    };
    let tls_identity = match form.tls_identity {
        None => old.and_then(|previous| previous.tls_identity.clone()),
        Some(None) => None,
        Some(Some(identity)) => Some(StoredIdentity::new(identity, cipher, id, reference)?),
    };
    Ok(StoredCredential {
        username,
        sealed_password,
        tls_identity,
    })
}

fn materialize(legacy: &Profiles, saved: &Document, cipher: &DeviceKeyCipher) -> Result<Profiles> {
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
            .as_ref()
            .map(|pem| export::normalize_ca(pem).map(|pem| Arc::from(pem.as_slice())))
            .transpose()?;
        let profile = Profile {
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
            managed: true,
        };
        ensure!(
            profiles.insert(id.clone(), Arc::new(profile)).is_none(),
            "MQTT 中继标识已被部署配置占用"
        );
    }
    Ok(profiles)
}

impl StoredCredential {
    fn open(&self, cipher: &DeviceKeyCipher, profile: &str, reference: &str) -> Result<Credential> {
        let password = cipher.open_mqtt_password(profile, reference, &self.sealed_password)?;
        Ok(Credential {
            username: self.username.clone(),
            password_file: None,
            password_inline: Some(Arc::new(password)),
            tls_identity: self
                .tls_identity
                .as_ref()
                .map(|identity| identity.open(cipher, profile, reference).map(Arc::new))
                .transpose()?,
        })
    }
}

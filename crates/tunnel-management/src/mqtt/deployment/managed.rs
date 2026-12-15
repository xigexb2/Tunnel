//! 持久化并热更新控制台管理的 MQTT 中继资源。

use super::{MqttBrokerSecurity, MqttDeploymentProfiles, Profile, Profiles, export};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, PoisonError},
};
use tokio::sync::{Mutex, OwnedRwLockWriteGuard};
use tunnel_session::State;
use tunnel_storage::{Database, DeviceKeyCipher};
use zeroize::Zeroizing;

#[path = "managed/identity.rs"]
pub(super) mod identity;
#[path = "managed/materialize.rs"]
mod materialize;
#[path = "managed/store_io.rs"]
mod store_io;

use identity::{IdentityForm, StoredIdentity};
use materialize::materialize;
use store_io::{Document, StoredCredential, StoredEntry, StoredProfile};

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

/// 将数据库冲突和暂时不可写与输入校验错误区分。
#[derive(Debug)]
pub(super) enum PersistenceError {
    Conflict,
    Unavailable,
}

impl std::fmt::Display for PersistenceError {
    /// 提供不含配置凭据的错误摘要。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Conflict => "MQTT 中继配置已变化",
            Self::Unavailable => "数据库中的 MQTT 中继配置暂时不可写",
        })
    }
}

impl std::error::Error for PersistenceError {}

pub(super) struct Store {
    cipher: Arc<DeviceKeyCipher>,
    document: Mutex<Document>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Form {
    label: String,
    host: String,
    #[serde(default)]
    security: MqttBrokerSecurity,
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
    /// 在数据库持有期间恢复中继快照，首次启动可使用部署配置作为初始输入。
    pub async fn open(
        db: &Database,
        profiles_file: Option<&Path>,
        cipher: Arc<DeviceKeyCipher>,
    ) -> Result<Self> {
        let document = store_io::open(db, profiles_file, cipher.clone()).await?;
        tokio::task::spawn_blocking(move || {
            let mut profiles = Self::default();
            let active = materialize(&document, &cipher)?;
            let catalog = Self::catalog_for(&active)?;
            profiles.publish(active, catalog);
            profiles.managed = Some(Arc::new(Store {
                cipher,
                document: Mutex::new(document),
            }));
            Ok(profiles)
        })
        .await?
    }

    /// 串行校验和提交中继编辑，数据库确认后才发布运行快照。
    ///
    /// # Cancel safety
    ///
    /// 开始处理后独立任务持有映射写锁直到提交并发布完成。
    pub(super) async fn save(
        &self,
        state: Arc<State>,
        id: String,
        owner: String,
        form: Option<Form>,
        gate: OwnedRwLockWriteGuard<()>,
    ) -> Result<Option<Arc<Profile>>> {
        let store = self.managed.clone().context("MQTT 中继配置存储未启用")?;
        let current = self.clone();
        // 发起持久化后持续完成内存发布，HTTP 请求断开不会中止已开始的更新。
        tokio::spawn(async move {
            let _gate = gate;
            let mut lock = store.document.lock().await;
            let previous = lock.get(&id).cloned();
            ensure!(
                previous
                    .as_ref()
                    .is_none_or(|entry| entry.profile.managed && entry.profile.owner == owner),
                PersistenceError::Conflict
            );
            let mut next = lock.clone();
            let edit_id = id.clone();
            let cipher = store.cipher.clone();
            let (next, active, catalog) = tokio::task::spawn_blocking(move || {
                if let Some(form) = form {
                    let old = next.get(&edit_id).map(|entry| &entry.profile);
                    let profile = profile_from_form(&edit_id, &owner, form, old, &cipher)?;
                    next.insert(edit_id, StoredEntry::encode(profile)?);
                } else {
                    next.remove(&edit_id);
                }
                store_io::check_size(&next)?;
                let active = materialize(&next, &cipher)?;
                let catalog = Self::catalog_for(&active)?;
                Ok::<_, anyhow::Error>((next, active, catalog))
            })
            .await??;
            let changed = store_io::write(
                &state.db,
                &id,
                previous.as_deref(),
                next.get(&id).map(Arc::as_ref),
            )
            .await
            .context(PersistenceError::Unavailable)?;
            ensure!(changed, PersistenceError::Conflict);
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
    let security = form.security;
    let keep_tls = old.is_some_and(|profile| profile.security == security);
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
            security,
            keep_tls,
        )?;
        ensure!(
            clients.insert(client.r#ref, credential).is_none(),
            InvalidProfile("独立认证引用重复")
        );
    }
    let ca_pem = match form.ca_pem {
        None => old
            .filter(|_| keep_tls)
            .and_then(|profile| profile.ca_pem.clone()),
        Some(None) => None,
        Some(Some(pem)) => Some(String::from_utf8(
            export::normalize_ca(&pem, security)
                .map_err(|_| ca_error(security))?
                .to_vec(),
        )?),
    };
    Ok(StoredProfile {
        owner: owner.to_owned(),
        label,
        host,
        port: form.port,
        security,
        namespace,
        server_name,
        enabled: form.enabled,
        allow_shared: form.allow_shared,
        managed: true,
        ca_pem,
        clients,
        server: store_credential(
            cipher,
            id,
            "server",
            form.server,
            old.map(|profile| &profile.server),
            security,
            keep_tls,
        )?,
    })
}

fn store_credential(
    cipher: &DeviceKeyCipher,
    id: &str,
    reference: &str,
    form: CredentialForm,
    old: Option<&StoredCredential>,
    security: MqttBrokerSecurity,
    keep_tls: bool,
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
        None => old
            .filter(|_| keep_tls)
            .and_then(|previous| previous.tls_identity.clone()),
        Some(None) => None,
        Some(Some(identity)) => Some(StoredIdentity::new(
            identity, security, cipher, id, reference,
        )?),
    };
    Ok(StoredCredential {
        username,
        sealed_password,
        tls_identity,
    })
}

fn ca_error(security: MqttBrokerSecurity) -> InvalidProfile {
    InvalidProfile(match security {
        MqttBrokerSecurity::Plain => "明文 MQTT 不支持 Broker CA 证书",
        MqttBrokerSecurity::Tls => "请填写有效的常规 TLS Broker CA 证书，最大 128 KiB",
        MqttBrokerSecurity::Pqc => "请填写有效的 ML-DSA-87 Broker CA 证书，最大 128 KiB",
    })
}

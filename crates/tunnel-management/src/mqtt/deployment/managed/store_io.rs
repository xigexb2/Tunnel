//! 在数据库中按中继标识保存配置，首次启动时初始化可选部署文件。

use super::{InvalidProfile, identity::StoredIdentity, materialize::materialize};
use crate::mqtt_deployment::{
    Credential, MqttBrokerSecurity, MqttDeploymentProfiles, Profile, export,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path, sync::Arc};
use tunnel_storage::{Database, DeviceKeyCipher};

/// 运行状态的 MQTT 配置命名空间。
const NAMESPACE: &str = "mqtt-relays";
/// 中继数据键前缀，由具体中继标识补全。
const PREFIX: &str = "profile:";
/// 与部署内容在同一事务提交的一次性初始化标记。
const INITIALIZED: &str = "initialized";
/// 当前配置集合的序列化容量上限，单位为字节。
const MAX_STORE: usize = 32 * 1024 * 1024;
/// 单个中继数据库值的容量上限，单位为字节。
const MAX_ENTRY: usize = 16 * 1024 * 1024;

pub(super) type Document = BTreeMap<String, Arc<StoredEntry>>;

/// 保留数据库实际字节，写入时比较旧值避免覆盖并发变更。
pub(super) struct StoredEntry {
    pub(super) profile: StoredProfile,
    bytes: Vec<u8>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredProfile {
    pub(super) owner: String,
    pub(super) label: String,
    pub(super) host: String,
    pub(super) port: u16,
    #[serde(default)]
    pub(super) security: MqttBrokerSecurity,
    pub(super) namespace: String,
    pub(super) server_name: String,
    pub(super) enabled: bool,
    pub(super) allow_shared: bool,
    pub(super) managed: bool,
    pub(super) ca_pem: Option<String>,
    pub(super) server: StoredCredential,
    pub(super) clients: BTreeMap<String, StoredCredential>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredCredential {
    pub(super) username: String,
    pub(super) sealed_password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) tls_identity: Option<StoredIdentity>,
}

impl StoredEntry {
    /// 将已校验的中继配置编码为数据库值，拒绝超出单值上限的输入。
    pub(super) fn encode(profile: StoredProfile) -> Result<Arc<Self>> {
        let bytes = serde_json::to_vec(&profile)?;
        ensure!(
            bytes.len() <= MAX_ENTRY,
            InvalidProfile("单个 MQTT 中继配置超过大小上限")
        );
        Ok(Arc::new(Self { profile, bytes }))
    }
}

/// 在当前数据库的单网关持有期内读取或一次性初始化 MQTT 配置。
pub(super) async fn open(
    db: &Database,
    profiles_file: Option<&Path>,
    cipher: Arc<DeviceKeyCipher>,
) -> Result<Document> {
    let initialized = db.runtime_value(NAMESPACE, INITIALIZED).await?;
    let records = db.runtime_values_with_prefix(NAMESPACE, PREFIX).await?;
    if let Some(marker) = initialized {
        ensure!(marker.as_slice() == b"1", "MQTT 中继初始化标记无效");
        return tokio::task::spawn_blocking(move || read(records)).await?;
    }
    ensure!(records.is_empty(), "MQTT 中继数据库记录缺少初始化标记");
    let profiles_file = profiles_file.map(Path::to_path_buf);
    let document =
        tokio::task::spawn_blocking(move || seed(profiles_file.as_deref(), &cipher)).await??;
    let values: Vec<_> = document
        .iter()
        .map(|(id, entry)| (format!("{PREFIX}{id}"), entry.bytes.as_slice()))
        .collect();
    let mut changes = Vec::with_capacity(values.len() + 1);
    changes.push((INITIALIZED, Some(b"1".as_slice())));
    changes.extend(
        values
            .iter()
            .map(|(key, bytes)| (key.as_str(), Some(*bytes))),
    );
    db.write_runtime_values(NAMESPACE, &changes)
        .await
        .context("初始化数据库中的 MQTT 中继")?;
    Ok(document)
}

/// 从数据库值恢复配置，并保留写入比较所需的原始字节。
fn read(records: Vec<(String, Vec<u8>)>) -> Result<Document> {
    let document: Document = records
        .into_iter()
        .map(|(key, bytes)| {
            let id = key.strip_prefix(PREFIX).context("MQTT 中继数据库键无效")?;
            ensure!(bytes.len() <= MAX_ENTRY, "单个 MQTT 中继配置超过大小上限");
            let profile = serde_json::from_slice(&bytes).context("解析数据库中的 MQTT 中继")?;
            Ok((id.to_owned(), Arc::new(StoredEntry { profile, bytes })))
        })
        .collect::<Result<_>>()?;
    check_size(&document)?;
    Ok(document)
}

/// 汇总已编码记录的字节数，限制运行快照的总内存开销。
pub(super) fn check_size(document: &Document) -> Result<()> {
    let bytes = document
        .values()
        .map(|entry| entry.bytes.len())
        .sum::<usize>();
    ensure!(
        bytes <= MAX_STORE,
        InvalidProfile("MQTT 中继配置超过大小上限")
    );
    Ok(())
}

/// 比较并替换一条数据库记录，冲突时保留已提交的值。
pub(super) async fn write(
    db: &Database,
    id: &str,
    previous: Option<&StoredEntry>,
    next: Option<&StoredEntry>,
) -> Result<bool> {
    db.compare_runtime_value(
        NAMESPACE,
        &format!("{PREFIX}{id}"),
        previous.map(|entry| entry.bytes.as_slice()),
        next.map(|entry| entry.bytes.as_slice()),
    )
    .await
}

/// 读取部署配置的证书和凭据，并生成可独立恢复的数据库记录。
fn seed(path: Option<&Path>, cipher: &DeviceKeyCipher) -> Result<Document> {
    let Some(path) = path else {
        return Ok(Document::new());
    };
    let profiles = MqttDeploymentProfiles::load(path)?.snapshot();
    let mut document = Document::new();
    for (id, profile) in profiles.iter() {
        document.insert(
            id.clone(),
            StoredEntry::encode(from_deployment(id, profile, cipher)?)?,
        );
    }
    check_size(&document)?;
    // 提交初始化标记前，以重启时的同一过程验证配置可以恢复。
    MqttDeploymentProfiles::catalog_for(&materialize(&document, cipher)?)?;
    Ok(document)
}

/// 将一个部署中继的文件引用解析为证书公文和密文凭据。
fn from_deployment(id: &str, profile: &Profile, cipher: &DeviceKeyCipher) -> Result<StoredProfile> {
    let ca_pem = if let Some(path) = profile.ca_pem.as_deref() {
        Some(String::from_utf8(
            export::read_ca(path, profile.security)?.to_vec(),
        )?)
    } else {
        None
    };
    let server = from_credential(id, "server", &profile.server, cipher)?;
    let clients = profile
        .clients
        .iter()
        .map(|(reference, credential)| {
            let stored = from_credential(id, &format!("client:{reference}"), credential, cipher)?;
            Ok((reference.clone(), stored))
        })
        .collect::<Result<_>>()?;
    Ok(StoredProfile {
        owner: profile.owner.clone(),
        label: profile.label.clone(),
        host: profile.host.clone(),
        port: profile.port,
        security: profile.security,
        namespace: profile.namespace.clone(),
        server_name: profile.server_name.clone(),
        enabled: profile.enabled,
        allow_shared: profile.allow_shared,
        managed: false,
        ca_pem,
        server,
        clients,
    })
}

/// 消费部署输入中的密码文件，并以中继和凭据引用限定密文用途。
fn from_credential(
    id: &str,
    reference: &str,
    credential: &Credential,
    cipher: &DeviceKeyCipher,
) -> Result<StoredCredential> {
    let password = credential.password()?;
    Ok(StoredCredential {
        username: credential.username.clone(),
        sealed_password: cipher.seal_mqtt_password(id, reference, &password)?,
        tls_identity: credential
            .tls_identity
            .as_deref()
            .map(|identity| StoredIdentity::seal(identity, cipher, id, reference))
            .transpose()?,
    })
}

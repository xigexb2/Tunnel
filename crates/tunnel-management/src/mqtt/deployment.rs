//! 读取部署侧的 MQTT Broker、权限目录及凭据文件。

use anyhow::{Context, Result, ensure};
use rustls::pki_types::ServerName;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, PoisonError, RwLock},
};
use tokio::sync::Notify;
use tunnel_gateway::{MqttBrokerConfig, MqttClientTlsIdentity, MqttPeer, MqttPeerTopics};
use tunnel_storage::{ClientMqttAccess, Database};
use zeroize::Zeroizing;

use crate::{MqttProfile, MqttProfiles};

#[path = "deployment/export.rs"]
mod export;
pub(crate) use export::DeploymentFiles;
#[path = "deployment/managed.rs"]
mod managed;
#[path = "deployment/resources.rs"]
pub(crate) mod resources;

const READ_BATCH: i64 = 128;
const MAX_PASSWORD_BYTES: usize = 1024;
type Profiles = BTreeMap<String, Arc<Profile>>;

#[derive(Clone, Default)]
pub struct MqttDeploymentProfiles {
    profiles: Arc<RwLock<Arc<Profiles>>>,
    catalog: MqttProfiles,
    managed: Option<Arc<managed::Store>>,
    enabled: Arc<RwLock<HashSet<String>>>,
    changed: Arc<Notify>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    label: String,
    owner: String,
    namespace: String,
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    server_name: String,
    ca_pem: Option<PathBuf>,
    #[serde(skip)]
    ca_inline: Option<Arc<[u8]>>,
    server: Credential,
    #[serde(default)]
    allow_shared: bool,
    #[serde(default)]
    clients: BTreeMap<String, Credential>,
    #[serde(default = "default_enabled")]
    enabled: bool,
    #[serde(skip)]
    managed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    username: String,
    password_file: Option<PathBuf>,
    #[serde(skip)]
    password_inline: Option<Arc<Zeroizing<String>>>,
    #[serde(skip)]
    tls_identity: Option<Arc<MqttClientTlsIdentity>>,
    #[serde(skip)]
    has_tls_identity: bool,
}

fn default_port() -> u16 {
    8883
}

fn default_enabled() -> bool {
    true
}

impl MqttDeploymentProfiles {
    pub fn load(path: &Path) -> Result<Self> {
        let path = path.canonicalize().context("查找 MQTT 接入配置")?;
        let directory = path.parent().context("MQTT 配置缺少父目录")?;
        let mut profiles: BTreeMap<String, Profile> = tunnel_config::read(&path)?;
        for (id, profile) in &mut profiles {
            profile.ca_pem = profile.ca_pem.as_ref().map(|ca| directory.join(ca));
            if let Some(ca) = profile.ca_pem.as_deref() {
                export::read_ca(ca).with_context(|| format!("MQTT 中继 {id} 的 Broker CA 无效"))?;
            } else {
                ensure!(
                    !profile.enabled,
                    "启用 MQTT 中继 {id} 须配置 ML-DSA-87 Broker CA"
                );
            }
            profile.server.resolve(directory)?;
            for credential in profile.clients.values_mut() {
                credential.resolve(directory)?;
            }
        }
        let profiles: BTreeMap<_, _> = profiles
            .into_iter()
            .map(|(id, profile)| (id, Arc::new(profile)))
            .collect();
        let catalog = Self::catalog_for(&profiles)?;
        let result = Self::default();
        result.publish(profiles, catalog);
        Ok(result)
    }

    fn catalog_for(profiles: &Profiles) -> Result<MqttProfiles> {
        let mut catalog = Vec::with_capacity(profiles.len());
        let mut usernames = HashSet::new();
        let mut servers = HashMap::new();
        let mut topics = HashMap::new();
        for (id, profile) in profiles {
            ensure!(
                tunnel_storage::valid_mqtt_identifier(id)
                    && (3..=40).contains(&profile.owner.len())
                    && tunnel_storage::valid_mqtt_identifier(&profile.owner)
                    && (1..=60).contains(&profile.label.trim().chars().count())
                    && !profile.label.chars().any(char::is_control),
                "MQTT 中继标识、所属账号或名称无效"
            );
            ensure!(
                valid_segment(&profile.namespace)
                    && ServerName::try_from(profile.server_name.as_str()).is_ok(),
                "MQTT 接入配置 {id} 的命名空间或隧道服务端名称无效"
            );
            let key = (
                broker_endpoint(&profile.host, profile.port),
                &profile.namespace,
            );
            let prior = topics.insert(key, profile.managed);
            ensure!(
                prior.is_none_or(|managed| !managed && !profile.managed),
                managed::InvalidProfile("同一个 Broker 的 MQTT 中继主题命名空间不可重复")
            );
            profile
                .broker("00000000-0000-0000-0000-000000000000")
                .validate()
                .with_context(|| format!("MQTT 接入配置 {id} 无效"))?;
            for credential in profile.clients.values() {
                ensure!(
                    credential.username != profile.server.username
                        && usernames.insert((
                            broker_endpoint(&profile.host, profile.port),
                            credential.username.clone(),
                        )),
                    managed::InvalidProfile("MQTT 独立认证账号在同一个 Broker 上必须唯一")
                );
            }
            if profile.enabled {
                catalog.push(MqttProfile {
                    id: id.to_owned(),
                    label: profile.label.clone(),
                    owner: profile.owner.clone(),
                    allow_shared: profile.allow_shared,
                    credential_refs: profile.clients.keys().cloned().collect(),
                });
            }
        }
        for profile in profiles.values() {
            let endpoint = broker_endpoint(&profile.host, profile.port);
            ensure!(
                !usernames.contains(&(endpoint.clone(), profile.server.username.clone())),
                "MQTT 独立认证账号与服务端账号重复"
            );
            let account = (endpoint, profile.server.username.as_str());
            let (owner, shared, multiple_owners) =
                servers
                    .entry(account)
                    .or_insert((profile.owner.as_str(), false, false));
            *multiple_owners |= *owner != profile.owner;
            *shared |= profile.allow_shared;
            ensure!(
                !(*multiple_owners && *shared),
                managed::InvalidProfile("MQTT 共用认证凭据仅限同一管理账号使用")
            );
        }
        MqttProfiles::new(catalog)
    }

    pub fn catalog(&self) -> &MqttProfiles {
        &self.catalog
    }

    pub fn bind_state(&self, state: &mut tunnel_session::State) {
        state.mqtt_profiles = self.enabled.clone();
    }

    pub async fn peers(&self, db: &Database) -> Result<Vec<MqttPeer>> {
        let profiles = self.snapshot();
        if !profiles.values().any(|profile| profile.enabled) {
            return Ok(Vec::new());
        }
        let mut after = String::new();
        let mut peers = Vec::new();
        loop {
            let rows = db.client_mqtt_access_batch(&after, READ_BATCH).await?;
            let Some(last) = rows.last() else { break };
            after.clone_from(&last.client_id);
            let last_page = rows.len() < READ_BATCH as usize;
            for row in rows {
                let Some(profile) = profiles
                    .get(&row.binding.profile_id)
                    .filter(|profile| profile.allows(&row))
                else {
                    continue;
                };
                peers.push(MqttPeer {
                    profile_id: row.binding.profile_id,
                    broker: profile.broker(&row.client_id),
                    topics: profile.topics(&row.client_id),
                    device_id: row.client_id,
                });
            }
            if last_page {
                break;
            }
        }
        Ok(peers)
    }

    pub async fn changed(&self) {
        self.changed.notified().await;
    }

    pub fn retain_current_peers(&self, peers: &mut Vec<MqttPeer>) -> bool {
        let profiles = self.snapshot();
        let before = peers.len();
        peers.retain(|peer| {
            profiles.get(&peer.profile_id).is_some_and(|profile| {
                profile.enabled
                    && profile.namespace == peer.topics.namespace
                    && profile.broker(&peer.device_id) == peer.broker
            })
        });
        peers.len() != before
    }

    fn snapshot(&self) -> Arc<Profiles> {
        self.profiles
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn resolve(&self, row: &ClientMqttAccess) -> Option<Arc<Profile>> {
        self.snapshot()
            .get(&row.binding.profile_id)
            .filter(|profile| profile.allows(row))
            .cloned()
    }
}

impl Profile {
    fn allows(&self, row: &ClientMqttAccess) -> bool {
        self.enabled
            && row.owner == self.owner
            && match row.binding.authentication {
                tunnel_storage::MqttAuthentication::Shared => self.allow_shared,
                tunnel_storage::MqttAuthentication::Independent => row
                    .binding
                    .credential_ref
                    .as_ref()
                    .is_some_and(|value| self.clients.contains_key(value)),
            }
    }

    fn topics(&self, device: &str) -> MqttPeerTopics {
        MqttPeerTopics {
            namespace: self.namespace.clone(),
            device: device.to_owned(),
        }
    }

    fn broker(&self, device: &str) -> MqttBrokerConfig {
        MqttBrokerConfig {
            host: self.host.clone(),
            port: self.port,
            client_id: client_id('s', &self.namespace, device),
            username: Some(self.server.username.clone()),
            password: None,
            password_file: self.server.password_file.clone(),
            ca_pem: self.ca_pem.clone(),
            client_cert_pem: None,
            client_key_pem: None,
            password_inline: self.server.password_inline.clone(),
            ca_inline: self.ca_inline.clone(),
            client_tls_inline: self.server.tls_identity.clone(),
        }
    }
}

impl Credential {
    fn resolve(&mut self, directory: &Path) -> Result<()> {
        ensure!(
            !self.username.is_empty()
                && self.username.len() <= 256
                && !self.username.chars().any(char::is_control),
            "MQTT Broker 用户名无效"
        );
        let file = self
            .password_file
            .as_mut()
            .context("MQTT Broker 认证缺少密码文件")?;
        *file = directory.join(&*file);
        self.password()?;
        Ok(())
    }

    fn password(&self) -> Result<Zeroizing<String>> {
        if let Some(password) = &self.password_inline {
            return Ok((**password).clone());
        }
        let path = self
            .password_file
            .as_ref()
            .context("MQTT Broker 认证缺少密码文件")?;
        let bytes =
            read_material(path, MAX_PASSWORD_BYTES + 2).context("读取 MQTT Broker 密码文件")?;
        let value = std::str::from_utf8(&bytes).context("MQTT 密码需使用 UTF-8")?;
        let value = value
            .strip_suffix("\r\n")
            .or_else(|| value.strip_suffix('\n'))
            .unwrap_or(value);
        ensure!(
            (20..=MAX_PASSWORD_BYTES).contains(&value.len())
                && !value.chars().any(char::is_control),
            "MQTT Broker 密码须为 20 至 1024 字节并且不含控制字符"
        );
        Ok(Zeroizing::new(value.to_owned()))
    }
}

fn broker_endpoint(host: &str, port: u16) -> (String, u16) {
    let host = host.trim_end_matches('.');
    let host = host.parse::<IpAddr>().map_or_else(
        |_| host.to_ascii_lowercase(),
        |ip| ip.to_canonical().to_string(),
    );
    (host, port)
}

fn valid_segment(value: &str) -> bool {
    (1..=80).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn client_id(role: char, namespace: &str, device: &str) -> String {
    format!("{role}-{namespace}-{device}")
}

fn read_material(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(path.is_file(), "MQTT 材料必须是普通文件");
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "MQTT 材料必须是普通文件");
    ensure!(metadata.len() <= limit as u64, "MQTT 材料超过大小上限");
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit + 1));
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        !bytes.is_empty() && bytes.len() <= limit,
        "MQTT 材料为空或超过大小上限"
    );
    Ok(bytes)
}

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
    sync::Arc,
};
use tunnel_gateway::{MqttBrokerConfig, MqttPeer, MqttPeerTopics};
use tunnel_storage::{ClientMqttAccess, Database};
use zeroize::Zeroizing;

use crate::{MqttProfile, MqttProfiles};

#[path = "deployment/export.rs"]
mod export;
pub(crate) use export::DeploymentFiles;

const READ_BATCH: i64 = 128;
const MAX_PASSWORD_BYTES: usize = 1024;

#[derive(Clone, Default)]
pub struct MqttDeploymentProfiles {
    profiles: Arc<BTreeMap<String, Profile>>,
    catalog: MqttProfiles,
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
    server: Credential,
    #[serde(default)]
    allow_shared: bool,
    #[serde(default)]
    clients: BTreeMap<String, Credential>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    username: String,
    password_file: PathBuf,
}

fn default_port() -> u16 {
    8883
}

impl MqttDeploymentProfiles {
    pub fn load(path: &Path) -> Result<Self> {
        let path = path.canonicalize().context("查找 MQTT 接入配置")?;
        let directory = path.parent().context("MQTT 配置缺少父目录")?;
        let mut profiles: BTreeMap<String, Profile> = tunnel_config::read(&path)?;
        let mut catalog = Vec::with_capacity(profiles.len());
        let mut usernames = HashSet::new();
        let mut servers = HashMap::new();
        for (id, profile) in &mut profiles {
            ensure!(
                valid_segment(&profile.namespace)
                    && ServerName::try_from(profile.server_name.as_str()).is_ok(),
                "MQTT 接入配置 {id} 的命名空间或隧道服务端名称无效"
            );
            if let Some(ca) = &mut profile.ca_pem {
                *ca = directory.join(&*ca);
                export::read_ca(ca).context("读取 MQTT Broker CA")?;
            }
            profile.server.resolve(directory)?;
            profile
                .broker("00000000-0000-0000-0000-000000000000")
                .validate()
                .with_context(|| format!("MQTT 接入配置 {id} 无效"))?;
            for credential in profile.clients.values_mut() {
                credential.resolve(directory)?;
                ensure!(
                    credential.username != profile.server.username
                        && usernames.insert((
                            broker_endpoint(&profile.host, profile.port),
                            credential.username.clone(),
                        )),
                    "MQTT 独立认证账号在同一个 Broker 上必须唯一"
                );
            }
            catalog.push(MqttProfile {
                id: id.to_owned(),
                label: profile.label.clone(),
                owner: profile.owner.clone(),
                allow_shared: profile.allow_shared,
                credential_refs: profile.clients.keys().cloned().collect(),
            });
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
                "MQTT 共用认证账号不能跨管理空间使用"
            );
        }
        Ok(Self {
            profiles: Arc::new(profiles),
            catalog: MqttProfiles::new(catalog)?,
        })
    }

    pub fn catalog(&self) -> &MqttProfiles {
        &self.catalog
    }

    pub async fn peers(&self, db: &Database) -> Result<Vec<MqttPeer>> {
        if self.profiles.is_empty() {
            return Ok(Vec::new());
        }
        let mut after = String::new();
        let mut peers = Vec::new();
        loop {
            let rows = db.client_mqtt_access_batch(&after, READ_BATCH).await?;
            let Some(last) = rows.last() else { break };
            after.clone_from(&last.client_id);
            for row in rows {
                let Some(profile) = self.resolve(&row) else {
                    continue;
                };
                peers.push(MqttPeer {
                    broker: profile.broker(&row.client_id),
                    topics: profile.topics(&row.client_id),
                    device_id: row.client_id,
                });
            }
        }
        Ok(peers)
    }

    fn resolve(&self, row: &ClientMqttAccess) -> Option<&Profile> {
        self.catalog
            .allows(&row.owner, &row.binding)
            .then(|| self.profiles.get(&row.binding.profile_id))
            .flatten()
    }
}

impl Profile {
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
            password_file: Some(self.server.password_file.clone()),
            ca_pem: self.ca_pem.clone(),
            client_cert_pem: None,
            client_key_pem: None,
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
        self.password_file = directory.join(&self.password_file);
        self.password()?;
        Ok(())
    }

    fn password(&self) -> Result<Zeroizing<String>> {
        let bytes = read_material(&self.password_file, MAX_PASSWORD_BYTES + 2)
            .context("读取 MQTT Broker 密码文件")?;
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

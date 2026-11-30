//! 加载虚拟网络的独立密钥，校验地址、角色及回环目标冲突

use super::visitors::read_private_key;
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{fs::File, io::AsyncReadExt, sync::watch, task::JoinSet};
use tunnel_client_runtime::plugins::virtual_net::{self, Addresses, Network};
use tunnel_device_identity::{ActiveIdentity, Config};
use zeroize::Zeroizing;

const MAX_NETWORKS: usize = 16;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "role", deny_unknown_fields)]
pub enum Input {
    Provider {
        local_ip: IpAddr,
        destination_ip: IpAddr,
        key_file: PathBuf,
        listen: SocketAddr,
    },
    Visitor {
        local_ip: IpAddr,
        destination_ip: IpAddr,
        key_file: PathBuf,
        path: String,
        secret_file: PathBuf,
    },
}

impl Input {
    pub(super) fn files(&self) -> impl Iterator<Item = &PathBuf> {
        match self {
            Self::Provider { key_file, .. } => [Some(key_file), None],
            Self::Visitor {
                key_file,
                secret_file,
                ..
            } => [Some(key_file), Some(secret_file)],
        }
        .into_iter()
        .flatten()
    }
}

pub(super) fn resolve_paths(entries: &mut [Input], directory: &Path) {
    for entry in entries {
        match entry {
            Input::Provider { key_file, .. } => *key_file = directory.join(&*key_file),
            Input::Visitor {
                key_file,
                secret_file,
                ..
            } => {
                *key_file = directory.join(&*key_file);
                *secret_file = directory.join(&*secret_file);
            }
        }
    }
}

enum Role {
    Provider(SocketAddr),
    Visitor {
        path: String,
        secret: Zeroizing<String>,
    },
}

struct Entry {
    network: Network,
    role: Role,
    fingerprint: [u8; 32],
}

/// 密钥文件内容发生变化时也需要重建接口和已认证会话
#[derive(Clone, PartialEq, Eq)]
pub struct Version {
    config: Vec<Input>,
    fingerprints: Vec<[u8; 32]>,
}

impl std::fmt::Debug for Version {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.config.fmt(formatter)
    }
}

#[derive(Default)]
pub struct Prepared(Vec<Entry>);

impl Prepared {
    pub async fn load(
        config: &[Input],
        visitors: &HashSet<(&'static str, SocketAddr)>,
        plugins: impl Iterator<Item = SocketAddr>,
        business_configured: bool,
    ) -> Result<Self> {
        ensure!(
            config.len() <= MAX_NETWORKS,
            "虚拟网络最多支持 {MAX_NETWORKS} 个端点"
        );
        if !config.is_empty() {
            virtual_net::validate_platform()?;
        }

        let mut addresses = HashSet::with_capacity(config.len() * 2);
        let mut listening: HashSet<_> = plugins.collect();
        let mut entries = Vec::with_capacity(config.len());
        for entry in config {
            let (local, peer, key_file, role) = match entry {
                Input::Provider {
                    local_ip,
                    destination_ip,
                    key_file,
                    listen,
                } => {
                    ensure!(
                        listen.ip().is_loopback() && listen.port() != 0,
                        "虚拟网络提供端需要非零回环端口"
                    );
                    ensure!(
                        listening.insert(*listen) && !visitors.contains(&("tcp", *listen)),
                        "虚拟网络回环目标 {listen} 已被占用"
                    );
                    (
                        *local_ip,
                        *destination_ip,
                        key_file,
                        Role::Provider(*listen),
                    )
                }
                Input::Visitor {
                    local_ip,
                    destination_ip,
                    key_file,
                    path,
                    secret_file,
                } => {
                    ensure!(
                        business_configured,
                        "虚拟网络访问端需要独立 gateway_endpoint"
                    );
                    tunnel_protocol::validate_path(path)?;
                    ensure!(
                        tokio::fs::canonicalize(key_file).await?
                            != tokio::fs::canonicalize(secret_file).await?,
                        "虚拟网络密钥与 STCP 密钥必须独立保存"
                    );
                    let secret = Zeroizing::new(read_private_key(secret_file).await?);
                    (
                        *local_ip,
                        *destination_ip,
                        key_file,
                        Role::Visitor {
                            path: path.clone(),
                            secret,
                        },
                    )
                }
            };
            let pair = Addresses::new(local, peer)?;
            ensure!(
                addresses.insert(local) && addresses.insert(peer),
                "虚拟网络地址与其他本地接口配置冲突"
            );
            let key = read_key(key_file).await.context("读取虚拟网络独立密钥")?;
            let mut hash = Sha256::new();
            hash.update(*key);
            if let Role::Visitor { secret, .. } = &role {
                hash.update(secret.as_bytes());
            }
            entries.push(Entry {
                network: Network::new(pair, key),
                role,
                fingerprint: hash.finalize().into(),
            });
        }
        Ok(Self(entries))
    }

    pub fn addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.0.iter().filter_map(|entry| match entry.role {
            Role::Provider(address) => Some(address),
            Role::Visitor { .. } => None,
        })
    }

    pub fn version(&self, config: &[Input]) -> Version {
        Version {
            config: config.to_vec(),
            fingerprints: self.0.iter().map(|entry| entry.fingerprint).collect(),
        }
    }

    /// 预留全部接口，任一绑定失败时回收本次已创建的设备
    pub fn bind(self) -> Result<Bound> {
        let mut bound = Bound {
            providers: Vec::new(),
            visitors: Vec::new(),
        };
        for Entry { network, role, .. } in self.0 {
            match role {
                Role::Provider(listen) => bound.providers.push(network.bind_provider(listen)?),
                Role::Visitor { path, secret } => {
                    bound.visitors.push(network.bind_visitor(path, secret)?)
                }
            }
        }
        Ok(bound)
    }
}

pub struct Bound {
    providers: Vec<virtual_net::Provider>,
    visitors: Vec<virtual_net::Visitor>,
}

impl Bound {
    pub async fn serve(
        self,
        business: Option<Config>,
        identity: watch::Receiver<Arc<ActiveIdentity>>,
    ) -> Result<()> {
        let mut jobs = JoinSet::new();
        for provider in self.providers {
            jobs.spawn(provider.serve());
        }
        for visitor in self.visitors {
            let config = business.clone().context("虚拟网络访问端缺少业务入口")?;
            jobs.spawn(visitor.serve(config, identity.clone()));
        }
        if jobs.is_empty() {
            return std::future::pending().await;
        }
        jobs.join_next().await.context("虚拟网络任务意外结束")??
    }
}

async fn read_key(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(
        tokio::fs::metadata(path).await?.is_file(),
        "虚拟网络密钥必须来自普通文件"
    );
    let file = File::open(path).await?;
    ensure!(
        file.metadata().await?.is_file(),
        "虚拟网络密钥必须来自普通文件"
    );
    let mut input = Zeroizing::new(String::new());
    file.take(67).read_to_string(&mut input).await?;
    let value = input
        .strip_suffix("\r\n")
        .or_else(|| input.strip_suffix('\n'))
        .unwrap_or(&input);
    ensure!(
        value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "虚拟网络密钥需要 64 个十六进制字符"
    );
    let mut key = Zeroizing::new([0; 32]);
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)?;
    }
    if key.iter().all(|byte| *byte == 0) {
        bail!("虚拟网络密钥不能全为零");
    }
    Ok(key)
}

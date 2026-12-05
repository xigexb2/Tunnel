//! 网关保存并通过已认证控制连接下发设备扩展配置

mod plugin;

use anyhow::{Result, ensure};
pub use plugin::{AssetArea, Plugin};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

/// 每类托管扩展允许的最大条目数
pub const MAX_ENTRIES: usize = 16;
/// 托管扩展配置存储使用的 JSON 字节上限
pub const MAX_CONFIG_BYTES: usize = 24 * 1024;
pub const LEASE_SECONDS: u64 = 18;

/// 设备本地运行的提供端插件和虚拟网络配置
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Profile {
    pub plugins: Vec<Plugin>,
    pub virtual_networks: Vec<VirtualNetwork>,
}

/// 控制会话按修订下发的扩展配置，租期使用秒，访问授权可以缺省
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub session: uuid::Uuid,
    pub revision: String,
    pub lease_seconds: u64,
    pub visitor_grant: Option<uuid::Uuid>,
    pub visitor_routes: Vec<crate::managed_visitors::Route>,
    pub profile: Profile,
}

/// 提供端监听本机地址，访问端通过已授权的网关路径接入
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "role", deny_unknown_fields)]
pub enum VirtualNetwork {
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
    },
}

impl Profile {
    /// 校验数量、回环监听、素材路径与网络地址，拒绝重复绑定和指回本扩展的上游
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.plugins.len() <= MAX_ENTRIES && self.virtual_networks.len() <= MAX_ENTRIES,
            "每类设备扩展不能超过 {MAX_ENTRIES} 项"
        );
        let mut listeners = HashSet::new();
        let mut networks = HashSet::new();
        for plugin in &self.plugins {
            let listen = plugin.listen();
            validate_listener(listen)?;
            ensure!(listeners.insert(listen), "托管扩展监听端口重复");
            for (_, path) in plugin.assets() {
                validate_asset(path)?;
            }
        }
        for entry in &self.virtual_networks {
            let (local, remote) = match entry {
                VirtualNetwork::Provider {
                    local_ip,
                    destination_ip,
                    key_file,
                    listen,
                } => {
                    validate_listener(*listen)?;
                    ensure!(listeners.insert(*listen), "托管扩展监听端口重复");
                    validate_asset(key_file)?;
                    (*local_ip, *destination_ip)
                }
                VirtualNetwork::Visitor {
                    local_ip,
                    destination_ip,
                    key_file,
                    path,
                } => {
                    crate::validate_path(path)?;
                    validate_asset(key_file)?;
                    (*local_ip, *destination_ip)
                }
            };
            ensure!(
                local.is_ipv4() == remote.is_ipv4()
                    && private(local)
                    && private(remote)
                    && networks.insert(local)
                    && networks.insert(remote),
                "虚拟网络地址族、私有地址或接口冲突检查失败"
            );
        }
        for plugin in &self.plugins {
            ensure!(
                plugin.upstreams().all(|address| {
                    address.port() != 0
                        && !address.ip().is_unspecified()
                        && !address.ip().is_multicast()
                        && !listeners.contains(&address)
                }),
                "插件上游地址无效或指向托管扩展监听端口"
            );
        }
        Ok(())
    }
}

/// 拒绝绝对路径、空分量和父目录跳转，素材实际访问仍须限定在设备根目录内
pub fn validate_asset(path: &Path) -> Result<()> {
    let text = path.to_str().unwrap_or_default();
    ensure!(
        !text.is_empty()
            && text.len() <= 240
            && text.split('/').all(|part| {
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && part.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                    })
            }),
        "设备素材必须使用受限目录内的相对路径"
    );
    Ok(())
}

fn validate_listener(listen: SocketAddr) -> Result<()> {
    ensure!(
        listen.ip().is_loopback() && listen.port() != 0,
        "托管扩展只允许非零回环监听"
    );
    Ok(())
}

fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(value) => {
            value.is_private() || (value.octets()[0] == 100 && value.octets()[1] & 0xc0 == 64)
        }
        IpAddr::V6(value) => value.is_unique_local(),
    }
}

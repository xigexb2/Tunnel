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

pub const MAX_ENTRIES: usize = 16;
pub const MAX_CONFIG_BYTES: usize = 24 * 1024;
pub const LEASE_SECONDS: u64 = 18;
pub const SESSION_HEADER: &str = "x-xigexb-device-runtime-session";

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Profile {
    pub plugins: Vec<Plugin>,
    pub virtual_networks: Vec<VirtualNetwork>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default, skip_serializing_if = "uuid::Uuid::is_nil")]
    pub session: uuid::Uuid,
    pub revision: String,
    pub role: String,
    pub lease_seconds: u64,
    pub visitor_grant: Option<uuid::Uuid>,
    pub visitor_routes: Vec<crate::managed_visitors::Route>,
    pub profile: Profile,
}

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
    pub fn validate(&self, role: &str) -> Result<()> {
        ensure!(
            self.plugins.len() <= MAX_ENTRIES && self.virtual_networks.len() <= MAX_ENTRIES,
            "每类设备扩展不能超过 {MAX_ENTRIES} 项"
        );
        ensure!(
            self.plugins.is_empty() || role == "provider",
            "提供端才能运行内置插件"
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
                    ensure!(role == "provider", "虚拟网络提供端与设备角色不符");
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
                    ensure!(role == "visitor", "虚拟网络访问端与设备角色不符");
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

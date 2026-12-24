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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ddns: Vec<crate::ddns::Assignment>,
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
    /// 校验数量、主机监听、素材路径与网络地址，拒绝重复绑定和指回本扩展的上游
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.plugins.len() <= MAX_ENTRIES && self.virtual_networks.len() <= MAX_ENTRIES,
            "每类设备扩展不能超过 {MAX_ENTRIES} 项"
        );
        let mut listeners = Vec::new();
        let mut networks = HashSet::new();
        for plugin in &self.plugins {
            let listen = plugin.listen();
            validate_listener(listen)?;
            ensure!(
                listeners
                    .iter()
                    .all(|other| !listener_conflicts(*other, listen)),
                "托管扩展监听地址和端口冲突"
            );
            listeners.push(listen);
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
                    ensure!(
                        listeners
                            .iter()
                            .all(|other| !listener_conflicts(*other, *listen)),
                        "托管扩展监听地址和端口冲突"
                    );
                    listeners.push(*listen);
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
                        && listeners
                            .iter()
                            .all(|listen| !listener_conflicts(*listen, address))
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

/// 校验设备扩展的本地 TCP 监听地址。
///
/// 监听可以绑定当前主机的具体地址，也可以使用通配地址。实际绑定时操作系统
/// 仍会拒绝不属于本机的具体地址。多播地址没有 TCP 监听语义，因此提前拒绝。
pub fn validate_listener(listen: SocketAddr) -> Result<()> {
    let valid_ip = match listen.ip() {
        IpAddr::V4(value) => !value.is_multicast() && !value.is_broadcast(),
        IpAddr::V6(value) => !value.is_multicast(),
    };
    ensure!(
        listen.port() != 0 && valid_ip,
        "托管扩展监听必须使用非零端口和本机可绑定的单播或通配地址"
    );
    Ok(())
}

/// 判断两个 TCP 监听地址是否可能由操作系统视为同一端口。
///
/// 通配地址可能覆盖双栈套接字的另一地址族，因此跨地址族也按冲突处理。
/// 两个不同地址族的具体地址可以复用端口。
pub fn listener_conflicts(left: SocketAddr, right: SocketAddr) -> bool {
    if left.port() != right.port() {
        return false;
    }
    if left.ip().is_unspecified() || right.ip().is_unspecified() {
        return true;
    }
    match (left.ip().to_canonical(), right.ip().to_canonical()) {
        (IpAddr::V4(left), IpAddr::V4(right)) => left == right,
        (IpAddr::V6(left), IpAddr::V6(right)) => left == right,
        _ => false,
    }
}

fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(value) => {
            value.is_private() || (value.octets()[0] == 100 && value.octets()[1] & 0xc0 == 64)
        }
        IpAddr::V6(value) => value.is_unique_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::{listener_conflicts, validate_listener};
    use std::net::SocketAddr;

    #[test]
    fn accepts_host_and_wildcard_listeners() {
        for value in [
            "0.0.0.0:18090",
            "192.0.2.10:18090",
            "[::]:18090",
            "[fe80::1%3]:18090",
        ] {
            assert!(validate_listener(value.parse::<SocketAddr>().expect("地址有效")).is_ok());
        }
    }

    #[test]
    fn rejects_multicast_broadcast_and_zero_port() {
        for value in ["224.0.0.1:18090", "255.255.255.255:18090", "127.0.0.1:0"] {
            assert!(validate_listener(value.parse::<SocketAddr>().expect("地址有效")).is_err());
        }
    }

    #[test]
    fn detects_wildcard_overlap_and_keeps_specific_families_separate() {
        let wildcard = "0.0.0.0:18090".parse().expect("地址有效");
        let loopback = "127.0.0.1:18090".parse().expect("地址有效");
        let ipv6 = "[::1]:18090".parse().expect("地址有效");
        let scoped = "[fe80::1%3]:18090".parse().expect("地址有效");
        assert!(listener_conflicts(wildcard, loopback));
        assert!(listener_conflicts(wildcard, ipv6));
        assert!(!listener_conflicts(loopback, ipv6));
        assert!(listener_conflicts(
            scoped,
            "[fe80::1%4]:18090".parse().expect("地址有效")
        ));
    }
}

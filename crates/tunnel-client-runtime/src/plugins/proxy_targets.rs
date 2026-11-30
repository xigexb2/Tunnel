//! 将前向代理的请求地址限制为配置中登记的固定 TCP 上游

use anyhow::{Context, Result, ensure};
use hyper::http::uri::Authority;
use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

const MAX_TARGETS: usize = 64;

#[derive(PartialEq, Eq, Hash)]
enum Host {
    Ip(IpAddr),
    Domain(String),
}

#[derive(PartialEq, Eq, Hash)]
pub(super) struct Key {
    host: Host,
    port: u16,
}

impl Key {
    /// 配置和 HTTP 请求使用带端口的 authority，IPv6 地址必须有方括号
    pub(super) fn parse(text: &str) -> Option<Self> {
        if text.len() > 260 || text.contains(['@', '%']) {
            return None;
        }
        let authority: Authority = text.parse().ok()?;
        let port = authority.port_u16()?;
        let host = authority.host();
        if let Some(host) = host.strip_prefix('[') {
            let address: Ipv6Addr = host.strip_suffix(']')?.parse().ok()?;
            return Self::from_ip(address.into(), port);
        }
        Self::from_domain(host, port)
    }

    pub(super) fn from_ip(ip: IpAddr, port: u16) -> Option<Self> {
        (port != 0).then(|| Self {
            host: Host::Ip(ip.to_canonical()),
            port,
        })
    }

    pub(super) fn from_domain(host: &str, port: u16) -> Option<Self> {
        let host = host.strip_suffix('.').unwrap_or(host);
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return Self::from_ip(ip.into(), port);
        }
        if port == 0 || host.len() > 253 || !host.split('.').all(valid_label) {
            return None;
        }
        Some(Self {
            host: Host::Domain(host.to_ascii_lowercase()),
            port,
        })
    }
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

pub(super) struct Targets(HashMap<Key, SocketAddr>);

impl Targets {
    pub(super) fn prepare(allowed: &BTreeMap<String, SocketAddr>) -> Result<Self> {
        ensure!(
            !allowed.is_empty() && allowed.len() <= MAX_TARGETS,
            "代理目标数量必须在 1 至 {MAX_TARGETS} 之间"
        );
        let mut targets = HashMap::with_capacity(allowed.len());
        for (authority, address) in allowed {
            let key = Key::parse(authority).context("代理目标名称无效")?;
            if let SocketAddr::V6(address) = address {
                ensure!(address.scope_id() == 0, "代理上游不能包含 IPv6 区域编号");
            }
            let ip = address.ip().to_canonical();
            let internal = match ip {
                IpAddr::V4(ip) => ip.is_private() || ip.is_loopback(),
                IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback(),
            };
            ensure!(
                internal && address.port() != 0,
                "代理上游必须是指定非零端口的私网或回环 IP 地址"
            );
            ensure!(
                targets
                    .insert(key, SocketAddr::new(ip, address.port()))
                    .is_none(),
                "代理目标规范化后重复"
            );
        }
        Ok(Self(targets))
    }

    pub(super) fn get(&self, key: &Key) -> Option<SocketAddr> {
        self.0.get(key).copied()
    }

    pub(super) fn contains(&self, address: SocketAddr) -> bool {
        let address = SocketAddr::new(address.ip().to_canonical(), address.port());
        self.0.values().any(|&target| target == address)
    }
}

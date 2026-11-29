//! 将 CONNECT 请求中的目标名称映射到固定 IP 和端口

use anyhow::{Result, ensure};
use hyper::{
    Request, Version,
    header::{self, HeaderMap},
    http::uri::Authority,
};
use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv6Addr, SocketAddr},
};

const MAX_TARGETS: usize = 64;

#[derive(PartialEq, Eq, Hash)]
pub(super) struct Key {
    host: String,
    port: u16,
}

pub(super) struct Targets(HashMap<Key, SocketAddr>);

impl Targets {
    pub(super) fn prepare(allowed: &BTreeMap<String, SocketAddr>) -> Result<Self> {
        ensure!(
            !allowed.is_empty() && allowed.len() <= MAX_TARGETS,
            "HTTP CONNECT 目标数量必须在 1 至 {MAX_TARGETS} 之间"
        );
        let mut targets = HashMap::with_capacity(allowed.len());
        for (authority, address) in allowed {
            let key =
                parse(authority).ok_or_else(|| anyhow::anyhow!("HTTP CONNECT 目标名称无效"))?;
            if let SocketAddr::V6(address) = address {
                ensure!(
                    address.scope_id() == 0,
                    "HTTP CONNECT 上游不能包含 IPv6 区域编号"
                );
            }
            let ip = address.ip().to_canonical();
            let internal = match ip {
                IpAddr::V4(ip) => ip.is_private() || ip.is_loopback(),
                IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback(),
            };
            ensure!(
                internal && address.port() != 0,
                "HTTP CONNECT 上游必须是指定非零端口的私网或回环 IP 地址"
            );
            ensure!(
                targets
                    .insert(key, SocketAddr::new(ip, address.port()))
                    .is_none(),
                "HTTP CONNECT 目标规范化后重复"
            );
        }
        Ok(Self(targets))
    }

    pub(super) fn get(&self, key: &Key) -> Option<SocketAddr> {
        self.0.get(key).copied()
    }

    pub(super) fn contains(&self, address: SocketAddr) -> bool {
        self.0.values().any(|&target| target == address)
    }
}

pub(super) fn request_authority<B>(request: &Request<B>) -> Option<Key> {
    let uri = request.uri();
    if request.version() != Version::HTTP_11
        || uri.scheme().is_some()
        || uri.path_and_query().is_some()
        || !valid_framing(request.headers())
    {
        return None;
    }
    let key = parse(uri.authority()?.as_str())?;
    let mut hosts = request.headers().get_all(header::HOST).iter();
    let host = parse(hosts.next()?.to_str().ok()?)?;
    (host == key && hosts.next().is_none()).then_some(key)
}

fn valid_framing(headers: &HeaderMap) -> bool {
    if [
        header::TRANSFER_ENCODING,
        header::TRAILER,
        header::EXPECT,
        header::UPGRADE,
    ]
    .iter()
    .any(|header| headers.contains_key(header))
    {
        return false;
    }
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    lengths
        .next()
        .is_none_or(|length| length.as_bytes() == b"0")
        && lengths.next().is_none()
}

fn parse(text: &str) -> Option<Key> {
    if text.len() > 260 || text.contains(['@', '%']) {
        return None;
    }
    let authority: Authority = text.parse().ok()?;
    let port = authority.port_u16().filter(|&port| port != 0)?;
    let host = authority.host();
    let host = if let Some(host) = host.strip_prefix('[') {
        let address: Ipv6Addr = host.strip_suffix(']')?.parse().ok()?;
        IpAddr::V6(address).to_canonical().to_string()
    } else if let Ok(ip) = host.parse::<IpAddr>() {
        ip.to_canonical().to_string()
    } else {
        let host = host.strip_suffix('.').unwrap_or(host);
        if host.len() > 253 || !host.split('.').all(valid_label) {
            return None;
        }
        host.to_ascii_lowercase()
    };
    Some(Key { host, port })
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

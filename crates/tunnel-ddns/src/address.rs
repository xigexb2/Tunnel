//! 公网地址的规范化和地址族校验。

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// DDNS 记录支持的地址族。
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

impl AddressFamily {
    /// 返回地址所属的地址族。
    pub fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::Ipv4,
            IpAddr::V6(_) => Self::Ipv6,
        }
    }

    /// 返回 DNS 记录类型。
    pub fn record_type(self) -> &'static str {
        match self {
            Self::Ipv4 => "A",
            Self::Ipv6 => "AAAA",
        }
    }
}

/// 客户端探测到的公网地址。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ObservedAddress {
    pub family: AddressFamily,
    pub address: IpAddr,
}

impl ObservedAddress {
    /// 构造并校验可用于 DDNS 的公网地址。
    pub fn new(address: IpAddr, family: AddressFamily) -> Result<Self> {
        ensure!(AddressFamily::of(address) == family, "地址族与 IP 不一致");
        validate_public(address)?;
        Ok(Self { family, address })
    }
}

/// 将输入地址规范化为严格的 IP 文本。
pub fn normalize_address(value: &str, family: AddressFamily) -> Result<ObservedAddress> {
    let value = value.trim();
    ensure!(!value.is_empty() && value.len() <= 64, "公网地址长度无效");
    let address = value
        .parse::<IpAddr>()
        .map_err(|_| anyhow::anyhow!("公网地址无效"))?;
    ObservedAddress::new(address, family)
}

fn validate_public(address: IpAddr) -> Result<()> {
    match address {
        IpAddr::V4(value) => validate_ipv4(value),
        IpAddr::V6(value) => validate_ipv6(value),
    }
}

fn validate_ipv4(value: Ipv4Addr) -> Result<()> {
    ensure!(!value.is_unspecified(), "IPv4 不能是未指定地址");
    ensure!(!value.is_loopback(), "IPv4 不能是回环地址");
    ensure!(!value.is_link_local(), "IPv4 不能是链路本地地址");
    ensure!(!value.is_multicast(), "IPv4 不能是组播地址");
    ensure!(!value.is_broadcast(), "IPv4 不能是广播地址");
    ensure!(!value.is_private(), "IPv4 不能是私有地址");
    ensure!(!value.is_documentation(), "IPv4 不能是文档地址");
    Ok(())
}

fn validate_ipv6(value: Ipv6Addr) -> Result<()> {
    ensure!(!value.is_unspecified(), "IPv6 不能是未指定地址");
    ensure!(!value.is_loopback(), "IPv6 不能是回环地址");
    ensure!(!value.is_unicast_link_local(), "IPv6 不能是链路本地地址");
    ensure!(!value.is_multicast(), "IPv6 不能是组播地址");
    ensure!(value.to_ipv4().is_none(), "IPv6 不能是 IPv4 映射地址");
    if value.segments()[0] == 0x2001 && value.segments()[1] == 0x0db8 {
        bail!("IPv6 不能是文档地址");
    }
    Ok(())
}

//! 活动日志的 IPv4/IPv6 CIDR 匹配。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(super) fn cidr_contains(cidr: &str, address: &str) -> bool {
    let Some((ip, mask)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(network), Ok(prefix)) = (ip.parse::<IpAddr>(), mask.parse::<u8>()) else {
        return false;
    };
    let Ok(address) = address.parse::<IpAddr>() else {
        return false;
    };
    match (network, address) {
        (IpAddr::V4(network), IpAddr::V4(address)) if prefix <= 32 => {
            mask_v4(network, address, prefix)
        }
        (IpAddr::V6(network), IpAddr::V6(address)) if prefix <= 128 => {
            mask_v6(network, address, prefix)
        }
        _ => false,
    }
}

fn mask_v4(network: Ipv4Addr, address: Ipv4Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from(network) & mask) == (u32::from(address) & mask)
}

fn mask_v6(network: Ipv6Addr, address: Ipv6Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    (u128::from(network) & mask) == (u128::from(address) & mask)
}

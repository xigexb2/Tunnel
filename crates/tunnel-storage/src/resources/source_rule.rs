//! 安全组和登录封禁共用的来源地址、网段及地理规则匹配器

use anyhow::{Context, Result, ensure};
use std::{
    cell::OnceCell,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use tunnel_geox::{GeoSelector, GeoSnapshot, active_snapshot};

/// 经过规范化的单地址、网段或地理条件
#[derive(Clone)]
pub struct SourceRule(Source);

#[derive(Clone)]
enum Source {
    Address(IpAddr),
    V4 {
        network: u32,
        mask: u32,
        prefix: u8,
    },
    V6 {
        network: u128,
        mask: u128,
        prefix: u8,
    },
    Geo(GeoSelector),
}

impl SourceRule {
    /// 解析最多 64 字节的来源条件，网络格式或前缀非法时返回错误
    pub fn parse(value: &str) -> Result<Self> {
        let value = match value.trim() {
            "国内" | "中国" | "中国大陆" => "GEOIP,CN",
            "国外" | "中国大陆以外" => "GEOIP,!CN",
            "美国" => "GEOIP,US",
            "日本" => "GEOIP,JP",
            "韩国" => "GEOIP,KR",
            "局域网" => "GEOIP,LAN",
            value => value,
        };
        ensure!(
            !value.is_empty() && value.len() <= 64,
            "来源不能为空或超过 64 字节"
        );
        if value.contains([',', '，']) {
            let value = if value.contains('，') {
                std::borrow::Cow::Owned(value.replace('，', ","))
            } else {
                std::borrow::Cow::Borrowed(value)
            };
            return Ok(Self(Source::Geo(
                value.parse().context("地理来源规则无效")?,
            )));
        }
        let Some((ip, prefix)) = value.split_once('/') else {
            let ip = value.parse::<IpAddr>().context("来源 IP 无效")?;
            return Ok(Self(Source::Address(ip.to_canonical())));
        };
        let prefix = prefix.parse::<u8>().context("网段前缀无效")?;
        match ip.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => Self::v4(ip, prefix),
            Ok(IpAddr::V6(ip)) => Self::v6(ip, prefix),
            Err(_) => Self::v4(abbreviated_ipv4(ip).context("来源网段无效")?, prefix),
        }
    }

    fn v4(ip: Ipv4Addr, prefix: u8) -> Result<Self> {
        ensure!(prefix <= 32, "IPv4 前缀须为 0–32");
        if prefix == 32 {
            return Ok(Self(Source::Address(ip.into())));
        }
        let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
        Ok(Self(Source::V4 {
            network: u32::from(ip) & mask,
            mask,
            prefix,
        }))
    }

    fn v6(ip: Ipv6Addr, prefix: u8) -> Result<Self> {
        ensure!(prefix <= 128, "IPv6 前缀须为 0–128");
        if let Some(mapped) = ip.to_ipv4_mapped().filter(|_| prefix >= 96) {
            return Self::v4(mapped, prefix - 96);
        }
        if prefix == 128 {
            return Ok(Self(Source::Address(ip.into())));
        }
        let mask = u128::MAX.checked_shl(u32::from(128 - prefix)).unwrap_or(0);
        Ok(Self(Source::V6 {
            network: u128::from(ip) & mask,
            mask,
            prefix,
        }))
    }
}

fn abbreviated_ipv4(value: &str) -> Option<Ipv4Addr> {
    // CIDR 简写只提供前三段中的一至三段，省略的末尾地址段按零补齐。
    let value = value.strip_suffix('.').unwrap_or(value);
    let mut octets = [0; 4];
    for (index, part) in value.split('.').enumerate() {
        if index == 3
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        octets[index] = part.parse().ok()?;
    }
    Some(Ipv4Addr::from(octets))
}

impl fmt::Display for SourceRule {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Source::Address(ip) => write!(output, "{ip}"),
            Source::V4 {
                network, prefix, ..
            } => write!(output, "{}/{prefix}", Ipv4Addr::from(*network)),
            Source::V6 {
                network, prefix, ..
            } => write!(output, "{}/{prefix}", Ipv6Addr::from(*network)),
            Source::Geo(selector) => selector.fmt(output),
        }
    }
}

/// 一次连接判定共享 GeoX 快照和 ASN 查询结果，普通地址匹配只比较地址。
pub struct SourceLookup {
    ip: IpAddr,
    geo: OnceCell<GeoSnapshot>,
    asn: OnceCell<Option<u32>>,
}

impl SourceLookup {
    /// 以单个来源地址构造可在多条规则之间共享的查询上下文
    pub fn new(ip: IpAddr) -> Self {
        Self {
            ip: ip.to_canonical(),
            geo: OnceCell::new(),
            asn: OnceCell::new(),
        }
    }

    /// 用同一来源查询匹配地址、网段或地理条件
    pub fn matches(&self, rule: &SourceRule) -> bool {
        match (&rule.0, self.ip) {
            (Source::Address(source), ip) => *source == ip,
            (Source::V4 { network, mask, .. }, IpAddr::V4(ip)) => u32::from(ip) & mask == *network,
            (Source::V6 { network, mask, .. }, IpAddr::V6(ip)) => u128::from(ip) & mask == *network,
            (Source::Geo(GeoSelector::Asn(expected)), ip) => {
                *self.asn.get_or_init(|| {
                    self.geo
                        .get_or_init(active_snapshot)
                        .autonomous_system_number(ip)
                }) == Some(*expected)
            }
            (Source::Geo(selector), ip) => {
                self.geo.get_or_init(active_snapshot).matches(selector, ip) == Some(true)
            }
            _ => false,
        }
    }
}

//! 直连规则只检查原始主机或 IP 字面量，域名解析结果不参与匹配

use anyhow::{Context, Result, ensure};
use std::net::{IpAddr, SocketAddr};

const MAX_RULES: usize = 256;
const MAX_BYTES: usize = 8192;

#[derive(Default)]
pub(super) struct NoProxy(Vec<Rule>);

enum Rule {
    All,
    Network(Subnet),
    Address(IpAddr, Option<u16>),
    Domain {
        name: String,
        subdomains_only: bool,
        port: Option<u16>,
    },
}

enum Subnet {
    V4 { masked: u32, mask: u32 },
    V6 { masked: u128, mask: u128 },
}

impl NoProxy {
    pub fn parse(value: &str) -> Result<Self> {
        ensure!(value.len() <= MAX_BYTES, "代理直连列表超过 8 KiB");
        let mut rules = Vec::new();
        for entry in value
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
        {
            ensure!(rules.len() < MAX_RULES, "代理直连规则超过 256 条");
            let rule = Rule::parse(entry)
                .with_context(|| format!("代理直连列表第 {} 条规则无效", rules.len() + 1))?;
            rules.push(rule);
        }
        Ok(Self(rules))
    }

    pub fn matches(&self, host: &str, port: u16) -> bool {
        if self.0.is_empty() {
            return false;
        }
        let ip = host.parse::<IpAddr>().ok();
        let host = host.strip_suffix('.').unwrap_or(host);
        self.0.iter().any(|rule| rule.matches(host, ip, port))
    }
}

impl Rule {
    fn parse(entry: &str) -> Result<Self> {
        if entry == "*" {
            return Ok(Self::All);
        }
        if let Some((ip, prefix)) = entry.split_once('/') {
            return Ok(Self::Network(Subnet::new(ip.parse()?, prefix.parse()?)?));
        }
        if let Ok(ip) = entry.parse::<IpAddr>() {
            return Ok(Self::Address(ip, None));
        }
        if let Ok(address) = entry.parse::<SocketAddr>() {
            ensure!(address.port() != 0, "代理直连端口不能为零");
            ensure!(
                !matches!(address, SocketAddr::V6(ip) if ip.scope_id() != 0),
                "代理直连地址不接受 IPv6 区域编号"
            );
            return Ok(Self::Address(address.ip(), Some(address.port())));
        }
        if let Some(ip) = entry.strip_prefix('[').and_then(|ip| ip.strip_suffix(']')) {
            return Ok(Self::Address(IpAddr::V6(ip.parse()?), None));
        }
        let (name, port) = match entry.split_once(':') {
            Some((name, port)) => {
                ensure!(
                    port.bytes().all(|ch| ch.is_ascii_digit()),
                    "代理直连端口格式无效"
                );
                let port = port.parse::<u16>()?;
                ensure!(port != 0, "代理直连端口不能为零");
                (name, Some(port))
            }
            None => (entry, None),
        };
        let domain = name.strip_prefix("*.").or_else(|| name.strip_prefix('.'));
        let subdomains_only = domain.is_some();
        let name = domain.unwrap_or(name);
        let name = name.strip_suffix('.').unwrap_or(name);
        ensure!(
            name.len() <= 253
                && name.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && label
                            .bytes()
                            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_'))
                }),
            "代理直连域名格式无效"
        );
        Ok(Self::Domain {
            name: name.to_owned(),
            subdomains_only,
            port,
        })
    }

    fn matches(&self, host: &str, ip: Option<IpAddr>, port: u16) -> bool {
        match self {
            Self::All => true,
            Self::Network(net) => ip.is_some_and(|ip| net.contains(ip)),
            Self::Address(address, rule_port) => {
                ip == Some(*address) && rule_port.is_none_or(|p| p == port)
            }
            Self::Domain {
                name,
                subdomains_only,
                port: rule_port,
            } => {
                if ip.is_some() || rule_port.is_some_and(|p| p != port) {
                    return false;
                }
                if host.eq_ignore_ascii_case(name) {
                    return !subdomains_only;
                }
                host.len().checked_sub(name.len()).is_some_and(|offset| {
                    offset > 1
                        && host.as_bytes()[offset - 1] == b'.'
                        && host
                            .get(offset..)
                            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(name))
                })
            }
        }
    }
}

impl Subnet {
    fn new(ip: IpAddr, prefix: u32) -> Result<Self> {
        let network = match ip {
            IpAddr::V4(ip) => {
                ensure!(prefix <= 32, "IPv4 前缀不能超过 32 位");
                let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                Self::V4 {
                    masked: u32::from(ip) & mask,
                    mask,
                }
            }
            IpAddr::V6(ip) => {
                ensure!(prefix <= 128, "IPv6 前缀不能超过 128 位");
                let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
                Self::V6 {
                    masked: u128::from(ip) & mask,
                    mask,
                }
            }
        };
        Ok(network)
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { masked, mask }, IpAddr::V4(ip)) => u32::from(ip) & mask == *masked,
            (Self::V6 { masked, mask }, IpAddr::V6(ip)) => u128::from(ip) & mask == *masked,
            _ => false,
        }
    }
}

//! 按来源、业务协议和本地目的端口匹配安全组规则。

mod bindings;
mod catalog;
mod replacement;

pub use bindings::BindingChange;
pub use catalog::{SecurityChange, SecurityGroupImpact};

use crate::PublicKind;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tunnel_protocol::{Kind, PrivateKind};

const MAX_SECURITY_GROUPS: i64 = 256;
const MAX_RULES: usize = 128;
const MAX_REMARK_BYTES: usize = 120;
const MAX_RULES_JSON_BYTES: usize = 65_535;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessAction {
    Allow,
    Deny,
}

impl AccessAction {
    fn name(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }

    fn read(value: &str) -> Result<Self, sqlx::Error> {
        match value {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            _ => Err(sqlx::Error::Protocol("安全组动作无效".into())),
        }
    }
}

/// 匹配映射的业务类别，同一个类别可经不同入口承载。
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SecurityProtocol {
    Tcp,
    Udp,
    Http,
    Https,
    Tcpmux,
    Stcp,
    Sudp,
    Xtcp,
}

impl From<Kind> for SecurityProtocol {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Tcp => Self::Tcp,
            Kind::Udp => Self::Udp,
        }
    }
}

impl From<PrivateKind> for SecurityProtocol {
    fn from(kind: PrivateKind) -> Self {
        match kind {
            PrivateKind::Stcp => Self::Stcp,
            PrivateKind::Sudp => Self::Sudp,
            PrivateKind::Xtcp => Self::Xtcp,
        }
    }
}

impl From<PublicKind> for SecurityProtocol {
    fn from(kind: PublicKind) -> Self {
        match kind {
            PublicKind::Http => Self::Http,
            PublicKind::Https => Self::Https,
            PublicKind::Tcpmux => Self::Tcpmux,
            PublicKind::Ws => Self::Http,
            PublicKind::Wss => Self::Https,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityRule {
    pub cidr: String,
    pub priority: u16,
    pub action: AccessAction,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<SecurityProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_start: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_end: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remark: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityGroupInput {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub enabled: bool,
    pub default_action: AccessAction,
    #[serde(default)]
    pub rules: Vec<SecurityRule>,
}

#[derive(Serialize)]
pub struct SecurityGroup {
    pub id: String,
    #[serde(flatten)]
    pub config: SecurityGroupInput,
}

impl SecurityGroup {
    /// 安全组版本覆盖所有可编辑字段，并区分同名的不同安全组。
    pub fn revision(&self) -> Result<String> {
        let encoded = serde_json::to_vec(self)?;
        Ok(tunnel_pki::fingerprint(&encoded))
    }
}

macro_rules! security_group_row {
    ($driver_row:ty, $text:ident) => {
        impl FromRow<'_, $driver_row> for SecurityGroup {
            fn from_row(row: &$driver_row) -> Result<Self, sqlx::Error> {
                let id: Option<String> = row.$text("id")?;
                let id = id.ok_or_else(|| sqlx::Error::Protocol("绑定的安全组不存在".into()))?;
                let raw: String = row.$text("rules")?;
                if raw.len() > MAX_RULES_JSON_BYTES {
                    return Err(sqlx::Error::Protocol("安全组规则超过存储上限".into()));
                }
                let rules =
                    serde_json::from_str(&raw).map_err(|source| sqlx::Error::ColumnDecode {
                        index: "rules".into(),
                        source: Box::new(source),
                    })?;
                Ok(Self {
                    id,
                    config: SecurityGroupInput {
                        name: row.$text("name")?,
                        description: row.$text("description")?,
                        enabled: row.try_get::<i64, _>("enabled")? != 0,
                        default_action: AccessAction::read(
                            &row.$text::<String, _>("default_action")?,
                        )?,
                        rules,
                    },
                })
            }
        }
    };
}

security_group_row!(SqliteRow, try_get);
security_group_row!(PgRow, try_get);
// MySQL 为二进制排序规则的字符列设置标记，仍需执行 UTF-8 校验。
security_group_row!(MySqlRow, try_get_unchecked);

#[derive(Clone, Copy)]
enum Network {
    V4(u32, u32),
    V6(u128, u128),
}

impl Network {
    fn parse(cidr: &str) -> Result<Self> {
        let cidr = cidr.trim();
        ensure!(cidr.len() <= 64, "CIDR 地址过长");
        let (ip, prefix) = match cidr.split_once('/') {
            Some((ip, prefix)) => (ip, Some(prefix.parse::<u8>().context("CIDR 前缀无效")?)),
            None => (cidr, None),
        };
        let ip = ip.parse::<IpAddr>().context("CIDR 地址无效")?;
        match ip {
            IpAddr::V4(ip) => Self::v4(ip, prefix.unwrap_or(32)),
            IpAddr::V6(ip) => Self::v6(ip, prefix.unwrap_or(128)),
        }
    }

    fn v4(ip: Ipv4Addr, prefix: u8) -> Result<Self> {
        ensure!(prefix <= 32, "IPv4 前缀须为 0–32");
        let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
        Ok(Self::V4(u32::from(ip) & mask, mask))
    }

    fn v6(ip: Ipv6Addr, prefix: u8) -> Result<Self> {
        ensure!(prefix <= 128, "IPv6 前缀须为 0–128");
        if let Some(mapped) = ip.to_ipv4_mapped().filter(|_| prefix >= 96) {
            return Self::v4(mapped, prefix - 96);
        }
        let mask = u128::MAX.checked_shl(u32::from(128 - prefix)).unwrap_or(0);
        Ok(Self::V6(u128::from(ip) & mask, mask))
    }

    fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4(network, mask), IpAddr::V4(ip)) => u32::from(ip) & mask == network,
            (Self::V6(network, mask), IpAddr::V6(ip)) => u128::from(ip) & mask == network,
            _ => false,
        }
    }
}

#[derive(Clone, Copy)]
struct DestinationPorts {
    start: u16,
    end: u16,
}

impl DestinationPorts {
    fn parse(start: Option<u16>, end: Option<u16>) -> Result<Option<Self>> {
        let Some(start) = start else {
            ensure!(end.is_none(), "设置结束端口前须指定起始端口");
            return Ok(None);
        };
        let end = end.unwrap_or(start);
        ensure!(
            start != 0 && end >= start,
            "端口范围须在 1–65535 且结束端口不小于起始端口"
        );
        Ok(Some(Self { start, end }))
    }

    fn contains(self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

#[derive(Clone)]
struct CompiledRule {
    index: usize,
    priority: u16,
    network: Network,
    protocol: Option<SecurityProtocol>,
    ports: Option<DestinationPorts>,
    action: AccessAction,
}

impl CompiledRule {
    fn compile(index: usize, rule: &SecurityRule) -> Result<Self> {
        ensure!(
            rule.remark.as_ref().is_none_or(|remark| {
                remark.len() <= MAX_REMARK_BYTES && !remark.chars().any(char::is_control)
            }),
            "规则备注最多 120 字节，且不能包含控制字符"
        );
        Ok(Self {
            index,
            priority: rule.priority,
            network: Network::parse(&rule.cidr)?,
            protocol: rule.protocol,
            ports: DestinationPorts::parse(rule.port_start, rule.port_end)?,
            action: rule.action,
        })
    }

    fn matches(
        &self,
        ip: IpAddr,
        protocol: Option<SecurityProtocol>,
        local_port: Option<u16>,
    ) -> bool {
        self.network.contains(ip)
            && self
                .protocol
                .is_none_or(|expected| protocol == Some(expected))
            && self
                .ports
                .is_none_or(|ports| local_port.is_some_and(|port| ports.contains(port)))
    }
}

#[derive(Clone)]
pub struct AccessPolicy {
    rules: Vec<CompiledRule>,
    default: AccessAction,
}

impl AccessPolicy {
    /// 停用的安全组与无放行规则的默认拒绝组共享此运行态表示。
    pub fn denies_all_sources(&self) -> bool {
        self.default == AccessAction::Deny
            && self
                .rules
                .iter()
                .all(|rule| rule.action == AccessAction::Deny)
    }

    pub fn deny_all() -> Self {
        Self {
            rules: Vec::new(),
            default: AccessAction::Deny,
        }
    }

    pub fn compile(config: &SecurityGroupInput) -> Result<Self> {
        ensure!(
            !config.name.trim().is_empty() && config.name.len() <= 120,
            "安全组名称无效"
        );
        ensure!(config.description.len() <= 360, "安全组描述过长");
        ensure!(config.rules.len() <= MAX_RULES, "每个安全组最多 128 条规则");
        let mut rules = Vec::with_capacity(config.rules.len());
        for (index, rule) in config.rules.iter().enumerate() {
            let compiled = CompiledRule::compile(index, rule)
                .with_context(|| format!("第 {} 条安全组规则无效", index + 1))?;
            if config.enabled && rule.enabled {
                rules.push(compiled);
            }
        }
        // 保留绑定的停用组及历史停用组均拒绝全部来源。
        if !config.enabled {
            return Ok(Self::deny_all());
        }
        // 优先级数值较小的规则优先，同优先级按配置顺序生效。
        rules.sort_unstable_by_key(|rule| (rule.priority, rule.index));
        Ok(Self {
            rules,
            default: config.default_action,
        })
    }

    /// 返回动作和首条命中规则在原配置中的索引，未知协议或端口仅匹配不限规则。
    pub fn decision_for(
        &self,
        ip: IpAddr,
        protocol: Option<SecurityProtocol>,
        local_port: Option<u16>,
    ) -> (AccessAction, Option<usize>) {
        let ip = ip.to_canonical();
        self.rules
            .iter()
            .find(|rule| rule.matches(ip, protocol, local_port))
            .map_or((self.default, None), |rule| (rule.action, Some(rule.index)))
    }

    pub fn allows_for(
        &self,
        ip: IpAddr,
        protocol: Option<SecurityProtocol>,
        local_port: Option<u16>,
    ) -> bool {
        self.decision_for(ip, protocol, local_port).0 == AccessAction::Allow
    }
}

fn validate_and_encode(config: &SecurityGroupInput) -> Result<String> {
    AccessPolicy::compile(config)?;
    let encoded = serde_json::to_string(&config.rules)?;
    ensure!(
        encoded.len() <= MAX_RULES_JSON_BYTES,
        "安全组规则超过存储上限"
    );
    Ok(encoded)
}

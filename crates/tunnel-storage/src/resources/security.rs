//! 按来源、业务协议和本地目的端口匹配安全组规则。

mod bindings;
mod catalog;
mod policy;
mod replacement;

pub use bindings::{BindingChange, SecurityBindingSpec, SecurityEndpointBinding};
pub use catalog::{SecurityChange, SecurityGroupImpact};
pub use policy::{AccessDecision, AccessPolicy, AccessPolicySet, GlobalSecurityPolicy};

use crate::{PublicKind, SourceLookup, SourceRule};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};

use tunnel_protocol::{Kind, PrivateKind};

const MAX_SECURITY_GROUPS: i64 = 256;
const DEFAULT_SECURITY_GROUP_ORDER: i64 = 10;
const MAX_RULES: usize = 128;
const MAX_REMARK_BYTES: usize = 120;
const MAX_RULES_JSON_BYTES: usize = 65_535;

/// 安全组规则匹配后的放行或拒绝决定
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

/// 单条来源条件及其访问动作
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

/// 安全组写入使用的默认动作、顺序和启用状态
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityGroupInput {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub enabled: bool,
    /// 是否将该安全组应用到所有系统入口、客户端和穿透业务。
    #[serde(default)]
    pub global_enabled: bool,
    /// 安全组执行顺序，数值越小越先匹配，所有新建安全组默认为 10。
    #[serde(default = "default_security_group_order")]
    pub global_order: i64,
    /// 强制应用到所有客户端、穿透业务和系统入口。
    #[serde(default)]
    pub global_forced: bool,
    pub default_action: AccessAction,
    #[serde(default)]
    pub rules: Vec<SecurityRule>,
}

/// 系统共享目录中的已持久化安全组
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
                        global_enabled: row.try_get::<i64, _>("global_enabled")? != 0,
                        global_order: row
                            .try_get::<i64, _>("global_order")
                            .unwrap_or(DEFAULT_SECURITY_GROUP_ORDER),
                        global_forced: row.try_get::<i64, _>("global_forced").unwrap_or_default()
                            != 0,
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
    source: SourceRule,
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
            source: SourceRule::parse(&rule.cidr)?,
            protocol: rule.protocol,
            ports: DestinationPorts::parse(rule.port_start, rule.port_end)?,
            action: rule.action,
        })
    }

    fn matches(
        &self,
        source: &SourceLookup,
        protocol: Option<SecurityProtocol>,
        local_port: Option<u16>,
    ) -> bool {
        self.protocol
            .is_none_or(|expected| protocol == Some(expected))
            && self
                .ports
                .is_none_or(|ports| local_port.is_some_and(|port| ports.contains(port)))
            && source.matches(&self.source)
    }
}

fn validate_and_encode(config: &SecurityGroupInput) -> Result<String> {
    AccessPolicy::compile(config)?;
    ensure!(
        (0..=i64::from(i32::MAX)).contains(&config.global_order),
        "安全组顺序必须在 0 至 2147483647 之间"
    );
    let encoded = serde_json::to_string(&config.rules)?;
    ensure!(
        encoded.len() <= MAX_RULES_JSON_BYTES,
        "安全组规则超过存储上限"
    );
    Ok(encoded)
}

fn default_security_group_order() -> i64 {
    DEFAULT_SECURITY_GROUP_ORDER
}

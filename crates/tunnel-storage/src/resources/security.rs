//! 按来源、业务协议和本地目的端口匹配安全组规则。

mod bindings;
mod catalog;
mod replacement;

pub use bindings::{BindingChange, SecurityBindingSpec};
pub use catalog::{SecurityChange, SecurityGroupImpact};

use crate::{PublicKind, SourceLookup, SourceRule};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use std::{net::IpAddr, sync::Arc};
use tunnel_protocol::{Kind, PrivateKind};

const MAX_SECURITY_GROUPS: i64 = 256;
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

/// 安全组写入使用的默认动作、规则顺序和启用状态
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
    /// 全局策略执行顺序，数值越小越先匹配。
    #[serde(default)]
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
                        global_order: row.try_get::<i64, _>("global_order").unwrap_or_default(),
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

/// 预编译的访问控制策略，可按实际来源和协议反复判断
#[derive(Clone)]
pub struct AccessPolicy {
    rules: Vec<CompiledRule>,
    default: AccessAction,
    delegate: Option<Arc<AccessPolicySet>>,
}

/// 按顺序组合多个全局安全组的运行态策略。
///
/// 每个策略先尝试匹配自身规则。首个命中的规则立即决定动作。所有规则都未命中时，
/// 使用最后一个安全组的默认动作。这样可以把全局安全组拆成有序的规则片段，避免前面
/// 安全组的默认动作遮蔽后续安全组中的更高优先级来源规则。
#[derive(Clone, Default)]
pub struct AccessPolicySet {
    layers: Vec<Vec<AccessPolicy>>,
}

/// 全局安全组编译后的策略及其强制标记。
#[derive(Clone)]
pub struct GlobalSecurityPolicy {
    pub policy: AccessPolicy,
    pub forced: bool,
}

impl AccessPolicySet {
    /// 将分层策略适配为既有单策略接口，保留完整的分层求值行为。
    pub fn as_policy(&self) -> AccessPolicy {
        AccessPolicy {
            rules: Vec::new(),
            default: AccessAction::Deny,
            delegate: Some(Arc::new(self.clone())),
        }
    }
    /// 按调用方提供的顺序创建策略集合。
    pub fn new(policies: impl IntoIterator<Item = AccessPolicy>) -> Self {
        Self {
            layers: vec![policies.into_iter().collect()],
        }
    }

    /// 按父层到子层创建策略链。每层内按调用方给出的顺序执行，父层未命中规则时才继续子层。
    pub fn from_layers(layers: impl IntoIterator<Item = Vec<AccessPolicy>>) -> Self {
        Self {
            layers: layers.into_iter().collect(),
        }
    }

    /// 返回策略集合是否为空。
    pub fn is_empty(&self) -> bool {
        self.layers.iter().all(Vec::is_empty)
    }

    /// 按安全组顺序执行来源、协议和端口判定。
    pub fn decision_for(
        &self,
        ip: IpAddr,
        protocol: Option<SecurityProtocol>,
        local_port: Option<u16>,
    ) -> (AccessAction, Option<usize>) {
        let mut fallback = AccessAction::Deny;
        for layer in &self.layers {
            for policy in layer {
                if let Some((action, rule)) = policy.match_rule_only(ip, protocol, local_port) {
                    return (action, Some(rule));
                }
                fallback = policy.decision_for(ip, protocol, local_port).0;
            }
        }
        (fallback, None)
    }

    /// 按策略集合判断来源是否放行。
    pub fn allows_for(
        &self,
        ip: IpAddr,
        protocol: Option<SecurityProtocol>,
        local_port: Option<u16>,
    ) -> bool {
        self.decision_for(ip, protocol, local_port).0 == AccessAction::Allow
    }
}

impl AccessPolicy {
    /// 停用的安全组与无放行规则的默认拒绝组共享此运行态表示。
    pub fn denies_all_sources(&self) -> bool {
        if let Some(delegate) = &self.delegate {
            return delegate
                .layers
                .iter()
                .all(|layer| layer.iter().all(Self::denies_all_sources));
        }
        self.default == AccessAction::Deny
            && self
                .rules
                .iter()
                .all(|rule| rule.action == AccessAction::Deny)
    }

    /// 构造默认拒绝全部请求的访问策略
    pub fn deny_all() -> Self {
        Self {
            rules: Vec::new(),
            default: AccessAction::Deny,
            delegate: None,
        }
    }

    /// 一次编译安全组规则，规则校验失败时返回错误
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
            delegate: None,
        })
    }

    /// 返回动作和首条命中规则在原配置中的索引，未知协议或端口仅匹配不限规则。
    pub fn decision_for(
        &self,
        ip: IpAddr,
        protocol: Option<SecurityProtocol>,
        local_port: Option<u16>,
    ) -> (AccessAction, Option<usize>) {
        if let Some(delegate) = &self.delegate {
            return delegate.decision_for(ip, protocol, local_port);
        }
        let source = SourceLookup::new(ip);
        self.rules
            .iter()
            .find(|rule| rule.matches(&source, protocol, local_port))
            .map_or((self.default, None), |rule| (rule.action, Some(rule.index)))
    }

    /// 仅匹配显式规则，不回退到安全组默认动作。
    pub fn match_rule_only(
        &self,
        ip: IpAddr,
        protocol: Option<SecurityProtocol>,
        local_port: Option<u16>,
    ) -> Option<(AccessAction, usize)> {
        let source = SourceLookup::new(ip);
        self.rules
            .iter()
            .find(|rule| rule.matches(&source, protocol, local_port))
            .map(|rule| (rule.action, rule.index))
    }

    /// 按来源、协议和本地端口求值，未匹配时使用安全组默认动作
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

//! 按来源、业务协议和本地目的端口匹配安全组规则。

use crate::{Database, PublicKind, row};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Row, any::AnyRow};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tunnel_protocol::{Kind, PrivateKind};
use uuid::Uuid;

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

    fn read(row: &AnyRow) -> Result<Self, sqlx::Error> {
        match row.try_get::<String, _>("default_action")?.as_str() {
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

impl FromRow<'_, AnyRow> for SecurityGroup {
    fn from_row(row: &AnyRow) -> Result<Self, sqlx::Error> {
        let raw = row::utf8(row, "rules")?;
        if raw.len() > MAX_RULES_JSON_BYTES {
            return Err(sqlx::Error::Protocol("安全组规则超过存储上限".into()));
        }
        let rules = serde_json::from_str(&raw).map_err(|source| sqlx::Error::ColumnDecode {
            index: "rules".into(),
            source: Box::new(source),
        })?;
        Ok(Self {
            id: row.try_get("id")?,
            config: SecurityGroupInput {
                name: row.try_get("name")?,
                description: row.try_get("description")?,
                enabled: row.try_get::<i64, _>("enabled")? != 0,
                default_action: AccessAction::read(row)?,
                rules,
            },
        })
    }
}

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
        // 优先级数值较小的规则优先，同优先级按配置顺序生效。
        rules.sort_unstable_by_key(|rule| (rule.priority, rule.index));
        Ok(Self {
            rules,
            default: if config.enabled {
                config.default_action
            } else {
                AccessAction::Allow
            },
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

#[derive(FromRow, Serialize)]
pub struct SecurityBinding {
    pub path: String,
    pub group_id: String,
}

impl Database {
    pub async fn security_groups(&self, owner: &str) -> Result<Vec<SecurityGroup>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT id,name,description,enabled,default_action,rules              FROM ingress_security_groups WHERE owner=? ORDER BY name,id LIMIT 256",
        )).bind(owner).fetch_all(&self.pool).await?)
    }

    pub async fn security_group(&self, owner: &str, id: &str) -> Result<Option<SecurityGroup>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT id,name,description,enabled,default_action,rules              FROM ingress_security_groups WHERE owner=? AND id=?",
        )).bind(owner).bind(id).fetch_optional(&self.pool).await?)
    }

    pub async fn create_security_group(
        &self,
        owner: &str,
        config: SecurityGroupInput,
    ) -> Result<SecurityGroup> {
        let rules = validate_and_encode(&config)?;
        let count: i64 = sqlx::query_scalar(
            &self.sql("SELECT COUNT(*) FROM ingress_security_groups WHERE owner=?"),
        )
        .bind(owner)
        .fetch_one(&self.pool)
        .await?;
        ensure!(count < MAX_SECURITY_GROUPS, "安全组数量已达上限");
        let id = Uuid::new_v4().to_string();
        sqlx::query(&self.sql(
            "INSERT INTO ingress_security_groups(owner,id,name,description,enabled,default_action,rules)              VALUES(?,?,?,?,?,?,?)",
        )).bind(owner).bind(&id).bind(config.name.trim()).bind(&config.description)
            .bind(i64::from(config.enabled)).bind(config.default_action.name())
            .bind(rules).execute(&self.pool).await?;
        Ok(SecurityGroup { id, config })
    }

    pub async fn update_security_group(
        &self,
        owner: &str,
        id: &str,
        config: &SecurityGroupInput,
    ) -> Result<bool> {
        let rules = validate_and_encode(config)?;
        let Some(_) = self.security_group(owner, id).await? else {
            return Ok(false);
        };
        sqlx::query(&self.sql(
            "UPDATE ingress_security_groups SET name=?,description=?,enabled=?,default_action=?,rules=?              WHERE owner=? AND id=?",
        )).bind(config.name.trim()).bind(&config.description).bind(i64::from(config.enabled))
            .bind(config.default_action.name()).bind(rules)
            .bind(owner).bind(id).execute(&self.pool).await?;
        Ok(true)
    }

    pub async fn delete_security_group(&self, owner: &str, id: &str) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            &self.sql("DELETE FROM ingress_security_bindings WHERE owner=? AND group_id=?"),
        )
        .bind(owner)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        let removed =
            sqlx::query(&self.sql("DELETE FROM ingress_security_groups WHERE owner=? AND id=?"))
                .bind(owner)
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                == 1;
        tx.commit().await?;
        Ok(removed)
    }

    pub async fn security_bindings(&self, owner: &str) -> Result<Vec<SecurityBinding>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT path,group_id FROM ingress_security_bindings WHERE owner=? ORDER BY path",
        ))
        .bind(owner)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn security_group_routes(&self, owner: &str, id: &str) -> Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            &self.sql("SELECT path FROM ingress_security_bindings WHERE owner=? AND group_id=?"),
        )
        .bind(owner)
        .bind(id)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn update_security_binding(
        &self,
        owner: &str,
        path: &str,
        id: Option<&str>,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(&self.sql("DELETE FROM ingress_security_bindings WHERE owner=? AND path=?"))
            .bind(owner)
            .bind(path)
            .execute(&mut *tx)
            .await?;
        if let Some(id) = id {
            sqlx::query(
                &self.sql(
                    "INSERT INTO ingress_security_bindings(owner,path,group_id) VALUES(?,?,?)",
                ),
            )
            .bind(owner)
            .bind(path)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    // 映射增删持有同一个协调锁，删除时在同一事务清理绑定。
    pub(crate) async fn delete_route_with_binding(
        &self,
        statement: &'static str,
        owner: &str,
        path: &str,
    ) -> Result<bool> {
        self.delete_route_with_binding_key(statement, owner, path, path, true)
            .await
    }

    pub(crate) async fn delete_route_with_binding_key(
        &self,
        statement: &'static str,
        owner: &str,
        key: &str,
        path: &str,
        remove_bandwidth: bool,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(&self.sql("DELETE FROM ingress_security_bindings WHERE owner=? AND path=?"))
            .bind(owner)
            .bind(path)
            .execute(&mut *tx)
            .await?;
        let removed = sqlx::query(&self.sql(statement))
            .bind(owner)
            .bind(key)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            == 1;
        if removed && remove_bandwidth {
            self.remove_mapping_bandwidth(&mut tx, owner, path).await?;
        }
        tx.commit().await?;
        Ok(removed)
    }

    pub async fn route_access(&self, owner: &str, path: &str) -> Result<Option<AccessPolicy>> {
        let group: Option<SecurityGroup> = sqlx::query_as(&self.sql(
            "SELECT g.id,g.name,g.description,g.enabled,g.default_action,g.rules              FROM ingress_security_bindings b JOIN ingress_security_groups g              ON b.owner=g.owner AND b.group_id=g.id WHERE b.owner=? AND b.path=?",
        )).bind(owner).bind(path).fetch_optional(&self.pool).await?;
        group
            .map(|group| AccessPolicy::compile(&group.config))
            .transpose()
    }
}

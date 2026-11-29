//! 来源规则按优先级计算，默认动作直接参与决策。

use crate::{Database, row};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Row, any::AnyRow};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use uuid::Uuid;

const MAX_SECURITY_GROUPS: i64 = 256;
const MAX_RULES: usize = 128;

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

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityRule {
    pub cidr: String,
    pub priority: u16,
    pub action: AccessAction,
    pub enabled: bool,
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
        let rules = serde_json::from_str(&row::utf8(row, "rules")?).map_err(|source| {
            sqlx::Error::ColumnDecode {
                index: "rules".into(),
                source: Box::new(source),
            }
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

#[derive(Clone)]
pub struct AccessPolicy {
    rules: Vec<(usize, Network, AccessAction)>,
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
            let network = Network::parse(&rule.cidr)?;
            if config.enabled && rule.enabled {
                rules.push((index, network, rule.action));
            }
        }
        // 稳定排序让同优先级规则按页面顺序生效。
        rules.sort_by_key(|(index, _, _)| config.rules[*index].priority);
        Ok(Self {
            rules,
            default: if config.enabled {
                config.default_action
            } else {
                AccessAction::Allow
            },
        })
    }

    pub fn decision(&self, ip: IpAddr) -> (AccessAction, Option<usize>) {
        let ip = ip.to_canonical();
        self.rules
            .iter()
            .find(|(_, network, _)| network.contains(ip))
            .map_or((self.default, None), |(index, _, action)| {
                (*action, Some(*index))
            })
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        self.decision(ip).0 == AccessAction::Allow
    }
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
        AccessPolicy::compile(&config)?;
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
            .bind(serde_json::to_string(&config.rules)?).execute(&self.pool).await?;
        Ok(SecurityGroup { id, config })
    }

    pub async fn update_security_group(
        &self,
        owner: &str,
        id: &str,
        config: &SecurityGroupInput,
    ) -> Result<bool> {
        AccessPolicy::compile(config)?;
        let Some(_) = self.security_group(owner, id).await? else {
            return Ok(false);
        };
        sqlx::query(&self.sql(
            "UPDATE ingress_security_groups SET name=?,description=?,enabled=?,default_action=?,rules=?              WHERE owner=? AND id=?",
        )).bind(config.name.trim()).bind(&config.description).bind(i64::from(config.enabled))
            .bind(config.default_action.name()).bind(serde_json::to_string(&config.rules)?)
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
        self.delete_route_with_binding_key(statement, owner, path, path)
            .await
    }

    pub(crate) async fn delete_route_with_binding_key(
        &self,
        statement: &'static str,
        owner: &str,
        key: &str,
        path: &str,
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

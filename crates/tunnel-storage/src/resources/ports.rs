//! 端口组按全局、账号或提供端授权，已停用映射保留端口分配。

mod page;

use crate::{Database, Mapping, row};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Row, any::AnyRow};
use std::collections::{BTreeSet, HashMap, HashSet};
use uuid::Uuid;

const DEFAULT_GROUP: &str = "00000000-0000-0000-0000-000000000000";
const MAX_BATCH: usize = 2048;
const MAX_GROUPS: usize = 256;
const ALLOCATION_ROWS: usize = 2 * u16::MAX as usize;
const PORT_GROUPS: &str =
    "SELECT id,name,enabled,scope,assignee FROM ingress_port_groups ORDER BY name,id LIMIT 256";
const PORT_ENTRIES: &str = "SELECT p.port,p.group_id,p.enabled,g.name AS group_name,g.enabled AS group_enabled,g.scope,g.assignee     FROM ingress_port_pool p JOIN ingress_port_groups g ON p.group_id=g.id ORDER BY p.port";

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PortScope {
    Global,
    Account,
    Provider,
}

impl PortScope {
    fn name(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Account => "account",
            Self::Provider => "provider",
        }
    }

    fn read(row: &AnyRow) -> Result<Self, sqlx::Error> {
        match row.try_get::<String, _>("scope")?.as_str() {
            "global" => Ok(Self::Global),
            "account" => Ok(Self::Account),
            "provider" => Ok(Self::Provider),
            _ => Err(sqlx::Error::Protocol("端口组授权范围无效".into())),
        }
    }

    fn allows(self, assignee: &str, owner: &str, provider: &str) -> bool {
        match self {
            Self::Global => true,
            Self::Account => assignee == owner,
            Self::Provider => assignee == provider,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PortGroupInput {
    pub name: String,
    pub enabled: bool,
    pub scope: PortScope,
    #[serde(default)]
    pub assignee: String,
}

#[derive(Serialize)]
pub struct PortGroup {
    pub id: String,
    #[serde(flatten)]
    pub config: PortGroupInput,
    pub builtin: bool,
}

impl FromRow<'_, AnyRow> for PortGroup {
    fn from_row(row: &AnyRow) -> Result<Self, sqlx::Error> {
        let id: String = row.try_get("id")?;
        Ok(Self {
            builtin: id == DEFAULT_GROUP,
            id,
            config: PortGroupInput {
                name: row.try_get("name")?,
                enabled: row.try_get::<i64, _>("enabled")? != 0,
                scope: PortScope::read(row)?,
                assignee: row.try_get("assignee")?,
            },
        })
    }
}

#[derive(Serialize)]
pub struct PortPoolEntry {
    pub port: u16,
    pub group_id: String,
    pub group_name: String,
    pub enabled: bool,
    pub group_enabled: bool,
    pub tcp_allocated: bool,
    pub udp_allocated: bool,
}

struct PoolEntry {
    view: PortPoolEntry,
    scope: PortScope,
    assignee: String,
}

impl PoolEntry {
    fn allows(&self, owner: &str, provider: &str) -> bool {
        self.view.enabled
            && self.view.group_enabled
            && self.scope.allows(&self.assignee, owner, provider)
    }
}

impl FromRow<'_, AnyRow> for PoolEntry {
    fn from_row(row: &AnyRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            view: PortPoolEntry {
                port: read_port(row)?,
                group_id: row.try_get("group_id")?,
                group_name: row.try_get("group_name")?,
                enabled: row.try_get::<i64, _>("enabled")? != 0,
                group_enabled: row.try_get::<i64, _>("group_enabled")? != 0,
                tcp_allocated: false,
                udp_allocated: false,
            },
            scope: PortScope::read(row)?,
            assignee: row.try_get("assignee")?,
        })
    }
}

fn read_port(row: &AnyRow) -> Result<u16, sqlx::Error> {
    u16::try_from(row.try_get::<i64, _>("port")?)
        .map_err(|_| sqlx::Error::Protocol("端口值超出范围".into()))
}

struct PortAccess {
    permit: Option<(PortScope, String, bool)>,
    required: bool,
}

impl FromRow<'_, AnyRow> for PortAccess {
    fn from_row(row: &AnyRow) -> Result<Self, sqlx::Error> {
        let permit = if row.try_get::<Option<i64>, _>("port_enabled")?.is_some() {
            Some((
                PortScope::read(row)?,
                row.try_get("assignee")?,
                row.try_get::<i64, _>("port_enabled")? != 0
                    && row.try_get::<i64, _>("group_enabled")? != 0,
            ))
        } else {
            None
        };
        Ok(Self {
            permit,
            required: row.try_get::<i64, _>("pool_required")? != 0,
        })
    }
}

#[derive(Serialize)]
pub struct PortAvailability {
    pub port: u16,
    pub group_name: String,
}

#[derive(Serialize)]
pub struct PortProvider {
    id: String,
    owner: String,
    label: String,
}

impl FromRow<'_, AnyRow> for PortProvider {
    fn from_row(row: &AnyRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            owner: row.try_get("owner")?,
            label: row::utf8(row, "label")?,
        })
    }
}

impl Database {
    pub async fn port_providers(&self) -> Result<Vec<PortProvider>> {
        Ok(sqlx::query_as(
            "SELECT d.id,o.owner,d.label FROM devices d JOIN device_owners o ON d.id=o.device \
             WHERE d.role='provider' ORDER BY o.owner,d.id LIMIT 1000",
        )
        .fetch_all(&self.pool)
        .await?)
    }
    pub(crate) async fn seed_port_resources(&self) -> Result<()> {
        sqlx::query(
            "INSERT INTO ingress_port_policy(id,pool_required) SELECT 1,0              WHERE NOT EXISTS(SELECT 1 FROM ingress_port_policy WHERE id=1)",
        ).execute(&self.pool).await?;
        sqlx::query(&self.sql(
            "INSERT INTO ingress_port_groups(id,name,enabled,scope,assignee)              SELECT ?,?,1,'global','' WHERE NOT EXISTS(SELECT 1 FROM ingress_port_groups WHERE id=?)",
        ))
        .bind(DEFAULT_GROUP).bind("默认全局组").bind(DEFAULT_GROUP)
        .execute(&self.pool).await?;
        Ok(())
    }

    pub async fn port_pool_required(&self) -> Result<bool> {
        let required: i64 =
            sqlx::query_scalar("SELECT pool_required FROM ingress_port_policy WHERE id=1")
                .fetch_one(&self.pool)
                .await?;
        Ok(required != 0)
    }

    pub async fn set_port_pool_required(&self, required: bool) -> Result<()> {
        sqlx::query(&self.sql("UPDATE ingress_port_policy SET pool_required=? WHERE id=1"))
            .bind(i64::from(required))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn port_groups(&self) -> Result<Vec<PortGroup>> {
        Ok(sqlx::query_as(PORT_GROUPS).fetch_all(&self.pool).await?)
    }

    async fn validate_port_group(&self, input: &PortGroupInput) -> Result<()> {
        ensure!(
            !input.name.trim().is_empty() && input.name.len() <= 120,
            "端口组名称无效"
        );
        let valid = match input.scope {
            PortScope::Global => input.assignee.is_empty(),
            PortScope::Account => self.account(&input.assignee).await?.is_some(),
            PortScope::Provider => sqlx::query_scalar::<_, String>(&self.sql(
                "SELECT d.id FROM devices d JOIN device_owners o ON o.device=d.id                  WHERE d.id=? AND d.role='provider'",
            )).bind(&input.assignee).fetch_optional(&self.pool).await?.is_some(),
        };
        ensure!(valid, "端口组授权目标无效");
        Ok(())
    }

    pub async fn create_port_group(&self, input: PortGroupInput) -> Result<PortGroup> {
        self.validate_port_group(&input).await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ingress_port_groups")
            .fetch_one(&self.pool)
            .await?;
        ensure!(count < MAX_GROUPS as i64, "端口组数量已达上限");
        let id = Uuid::new_v4().to_string();
        sqlx::query(&self.sql(
            "INSERT INTO ingress_port_groups(id,name,enabled,scope,assignee) VALUES(?,?,?,?,?)",
        ))
        .bind(&id)
        .bind(input.name.trim())
        .bind(i64::from(input.enabled))
        .bind(input.scope.name())
        .bind(&input.assignee)
        .execute(&self.pool)
        .await?;
        Ok(PortGroup {
            id,
            config: input,
            builtin: false,
        })
    }

    pub async fn update_port_group(&self, id: &str, input: PortGroupInput) -> Result<bool> {
        ensure!(id != DEFAULT_GROUP, "默认端口组不可编辑");
        self.validate_port_group(&input).await?;
        let Some(_) = self.port_group(id).await? else {
            return Ok(false);
        };
        sqlx::query(
            &self.sql(
                "UPDATE ingress_port_groups SET name=?,enabled=?,scope=?,assignee=? WHERE id=?",
            ),
        )
        .bind(input.name.trim())
        .bind(i64::from(input.enabled))
        .bind(input.scope.name())
        .bind(&input.assignee)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(true)
    }

    pub async fn delete_port_group(&self, id: &str) -> Result<bool> {
        ensure!(id != DEFAULT_GROUP, "默认端口组不可删除");
        let mut tx = self.pool.begin().await?;
        sqlx::query(&self.sql("UPDATE ingress_port_pool SET group_id=? WHERE group_id=?"))
            .bind(DEFAULT_GROUP)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let affected = sqlx::query(&self.sql("DELETE FROM ingress_port_groups WHERE id=?"))
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok(affected == 1)
    }

    async fn port_group(&self, id: &str) -> Result<Option<PortGroup>> {
        Ok(sqlx::query_as(
            &self.sql("SELECT id,name,enabled,scope,assignee FROM ingress_port_groups WHERE id=?"),
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?)
    }

    pub async fn native_port_permitted(&self, owner: &str, mapping: &Mapping) -> Result<bool> {
        self.native_port_permitted_for(owner, mapping, &[]).await
    }

    /// 一个入口只能转发给均获端口组授权的提供端。
    pub async fn native_port_permitted_for(
        &self,
        owner: &str,
        mapping: &Mapping,
        backends: &[crate::NativeBackend],
    ) -> Result<bool> {
        let Some(port) = mapping.port else {
            return Ok(true);
        };
        let access: PortAccess = sqlx::query_as(&self.sql(
            "SELECT q.pool_required,p.enabled AS port_enabled,g.enabled AS group_enabled,g.scope,g.assignee              FROM ingress_port_policy q LEFT JOIN ingress_port_pool p ON p.port=?              LEFT JOIN ingress_port_groups g ON p.group_id=g.id WHERE q.id=1",
        )).bind(i64::from(port)).fetch_one(&self.pool).await?;
        Ok(match access.permit {
            Some((scope, assignee, enabled)) => {
                enabled
                    && scope.allows(&assignee, owner, &mapping.provider)
                    && backends
                        .iter()
                        .all(|backend| scope.allows(&assignee, owner, &backend.provider))
            }
            None => !access.required,
        })
    }

    pub async fn port_pool_entries(&self) -> Result<Vec<PortPoolEntry>> {
        let (ports, allocated) = tokio::try_join!(self.list_port_pool(), self.port_occupation())?;
        Ok(ports
            .into_iter()
            .map(|entry| {
                let mut row = entry.view;
                let occupation = allocated.get(&row.port).copied().unwrap_or_default();
                row.tcp_allocated = occupation.0;
                row.udp_allocated = occupation.1;
                row
            })
            .collect())
    }

    pub async fn available_ports(
        &self,
        owner: &str,
        provider: &str,
        kind: &str,
    ) -> Result<Vec<PortAvailability>> {
        ensure!(matches!(kind, "tcp" | "udp"), "端口协议无效");
        let (ports, allocated) = tokio::try_join!(self.list_port_pool(), self.port_occupation())?;
        Ok(ports
            .into_iter()
            .filter(|entry| {
                let used = allocated.get(&entry.view.port).copied().unwrap_or_default();
                entry.allows(owner, provider) && !(if kind == "tcp" { used.0 } else { used.1 })
            })
            .map(|entry| PortAvailability {
                port: entry.view.port,
                group_name: entry.view.group_name,
            })
            .collect())
    }

    async fn list_port_pool(&self) -> Result<Vec<PoolEntry>> {
        Ok(sqlx::query_as(PORT_ENTRIES).fetch_all(&self.pool).await?)
    }

    async fn port_occupation(&self) -> Result<HashMap<u16, (bool, bool)>> {
        let mut ports = HashMap::<u16, (bool, bool)>::new();
        let rows = sqlx::query("SELECT port,kind FROM native_routes")
            .fetch_all(&self.pool)
            .await?;
        ensure!(rows.len() <= ALLOCATION_ROWS, "端口占用记录超出范围");
        for row in rows {
            let flags = ports.entry(read_port(&row)?).or_default();
            match row.try_get::<String, _>("kind")?.as_str() {
                "tcp" => flags.0 = true,
                "udp" => flags.1 = true,
                _ => {}
            }
        }
        Ok(ports)
    }

    pub async fn add_port_pool(&self, group_id: &str, ports: &[u16]) -> Result<()> {
        let ports = batch_ports(ports)?;
        ensure!(self.port_group(group_id).await?.is_some(), "端口组不存在");
        let mut tx = self.pool.begin().await?;
        for port in ports {
            sqlx::query(
                &self.sql("INSERT INTO ingress_port_pool(port,group_id,enabled) VALUES(?,?,1)"),
            )
            .bind(i64::from(port))
            .bind(group_id)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn update_port_pool(
        &self,
        ports: &[u16],
        group_id: Option<&str>,
        enabled: Option<bool>,
    ) -> Result<()> {
        let ports = batch_ports(ports)?;
        ensure!(group_id.is_some() || enabled.is_some(), "缺少端口池变更");
        if let Some(group_id) = group_id {
            ensure!(self.port_group(group_id).await?.is_some(), "端口组不存在");
        }
        let present: HashSet<u16> = self
            .list_port_pool()
            .await?
            .into_iter()
            .map(|entry| entry.view.port)
            .collect();
        ensure!(
            ports.iter().all(|port| present.contains(port)),
            "部分端口不在端口池"
        );
        let mut tx = self.pool.begin().await?;
        for port in ports {
            if let Some(group_id) = group_id {
                sqlx::query(&self.sql("UPDATE ingress_port_pool SET group_id=? WHERE port=?"))
                    .bind(group_id)
                    .bind(i64::from(port))
                    .execute(&mut *tx)
                    .await?;
            }
            if let Some(enabled) = enabled {
                sqlx::query(&self.sql("UPDATE ingress_port_pool SET enabled=? WHERE port=?"))
                    .bind(i64::from(enabled))
                    .bind(i64::from(port))
                    .execute(&mut *tx)
                    .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn delete_port_pool(&self, ports: &[u16]) -> Result<()> {
        let ports = batch_ports(ports)?;
        let occupation = self.port_occupation().await?;
        ensure!(
            ports.iter().all(|port| !occupation.contains_key(port)),
            "请先删除或移走占用端口的映射"
        );
        let mut tx = self.pool.begin().await?;
        for port in ports {
            let result = sqlx::query(&self.sql("DELETE FROM ingress_port_pool WHERE port=?"))
                .bind(i64::from(port))
                .execute(&mut *tx)
                .await?;
            ensure!(result.rows_affected() == 1, "部分端口不在端口池");
        }
        tx.commit().await?;
        Ok(())
    }
}

fn batch_ports(ports: &[u16]) -> Result<BTreeSet<u16>> {
    ensure!(
        !ports.is_empty() && ports.len() <= MAX_BATCH && !ports.contains(&0),
        "每次须提交 1 到 2048 个有效端口"
    );
    let sorted: BTreeSet<_> = ports.iter().copied().collect();
    ensure!(sorted.len() == ports.len(), "端口批次包含重复值");
    Ok(sorted)
}

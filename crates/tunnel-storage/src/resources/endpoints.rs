//! Endpoint 入口节点登记，保存控制面地址和启用状态，不保存私钥材料。

use crate::{
    Database,
    repository::{native_read, native_transaction},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const MAX_NODES: usize = 256;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointInput {
    pub name: String,
    pub address: String,
    pub enabled: bool,
}

#[derive(Clone, Serialize)]
pub struct EndpointNode {
    pub id: String,
    pub name: String,
    pub address: String,
    pub enabled: bool,
    pub status: &'static str,
    pub active_listeners: u32,
    pub active_connections: u32,
    pub capabilities: Vec<String>,
}

/// Endpoint 删除结果，调用方需要在存在引用时保留登记记录。
pub enum EndpointDeletion {
    Deleted,
    NotFound,
    InUse,
}

fn normalize(input: &mut EndpointInput) -> Result<()> {
    input.name = input.name.trim().to_owned();
    input.address = input.address.trim().to_owned();
    ensure!(
        (1..=120).contains(&input.name.len()),
        "Endpoint 名称长度无效"
    );
    ensure!(
        input.name.chars().all(|ch| !ch.is_control()),
        "Endpoint 名称不能包含控制字符"
    );
    ensure!(
        (1..=255).contains(&input.address.len()),
        "Endpoint 控制面地址长度无效"
    );
    ensure!(
        input.address.chars().all(|ch| !ch.is_control()),
        "Endpoint 控制面地址不能包含控制字符"
    );
    ensure!(
        !input.address.contains([' ', '\\', '"', '\'']),
        "Endpoint 控制面地址格式无效"
    );
    Ok(())
}

fn empty_runtime(id: String, name: String, address: String, enabled: bool) -> EndpointNode {
    EndpointNode {
        id,
        name,
        address,
        enabled,
        status: if enabled { "offline" } else { "disabled" },
        active_listeners: 0,
        active_connections: 0,
        capabilities: Vec::new(),
    }
}

impl Database {
    pub async fn endpoint_nodes(&self) -> Result<Vec<EndpointNode>> {
        native_read!(self, pool, {
            let rows = sqlx::query(sqlx::AssertSqlSafe(&*self.sql(
                "SELECT id,name,address,enabled FROM ingress_endpoint_nodes ORDER BY name,id",
            )))
            .fetch_all(pool)
            .await?;
            rows.into_iter()
                .map(|row| {
                    Ok(empty_runtime(
                        row.try_get_unchecked("id")?,
                        row.try_get_unchecked("name")?,
                        row.try_get_unchecked("address")?,
                        row.try_get::<i64, _>("enabled")? != 0,
                    ))
                })
                .collect()
        })
    }

    pub async fn create_endpoint_node(&self, mut input: EndpointInput) -> Result<EndpointNode> {
        normalize(&mut input)?;
        let count: i64 = native_read!(self, pool, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(
                &*self.sql("SELECT COUNT(*) FROM ingress_endpoint_nodes"),
            ))
            .fetch_one(pool)
            .await?
        });
        ensure!(count < MAX_NODES as i64, "Endpoint 节点数量已达上限");
        let id = Uuid::new_v4().to_string();
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(i64::MAX as u128) as i64;
        let mut tx = self.begin_native_write().await?;
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*self.sql("INSERT INTO ingress_endpoint_nodes(id,name,address,enabled,created_at) VALUES(?,?,?,?,?)")))
                .bind(&id).bind(&input.name).bind(&input.address).bind(i64::from(input.enabled)).bind(created_at)
                .execute(connection).await?;
        });
        tx.commit().await?;
        Ok(empty_runtime(id, input.name, input.address, input.enabled))
    }

    pub async fn update_endpoint_node(
        &self,
        id: &str,
        mut input: EndpointInput,
    ) -> Result<Option<EndpointNode>> {
        normalize(&mut input)?;
        let mut tx = self.begin_native_write().await?;
        let changed = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*self.sql(
                "UPDATE ingress_endpoint_nodes SET name=?,address=?,enabled=? WHERE id=?",
            )))
            .bind(&input.name)
            .bind(&input.address)
            .bind(i64::from(input.enabled))
            .bind(id)
            .execute(connection)
            .await?
            .rows_affected()
                == 1
        });
        if !changed {
            return Ok(None);
        }
        tx.commit().await?;
        Ok(Some(empty_runtime(
            id.to_owned(),
            input.name,
            input.address,
            input.enabled,
        )))
    }

    pub async fn delete_endpoint_node(&self, id: &str) -> Result<EndpointDeletion> {
        let mut tx = self.begin_native_write().await?;
        let result = native_transaction!(&mut tx, connection, {
            let exists = sqlx::query(sqlx::AssertSqlSafe(
                &*self.sql("SELECT 1 FROM ingress_endpoint_nodes WHERE id=?"),
            ))
            .bind(id)
            .fetch_optional(&mut *connection)
            .await?
            .is_some();
            if !exists {
                Ok::<EndpointDeletion, sqlx::Error>(EndpointDeletion::NotFound)
            } else {
                // 端口组使用 JSON 数组保存 Endpoint 编号，逐行解析以避免 LIKE 造成前缀误匹配。
                let port_groups = sqlx::query(sqlx::AssertSqlSafe(&*self.sql(
                    "SELECT endpoint_id FROM ingress_port_groups WHERE endpoint_id IS NOT NULL",
                )))
                .fetch_all(&mut *connection)
                .await?;
                let port_group_used = port_groups.into_iter().any(|row| {
                    let raw = row
                        .try_get::<Option<String>, _>("endpoint_id")
                        .ok()
                        .flatten();
                    super::decode_endpoint_ids(raw)
                        .iter()
                        .any(|value| value == id)
                });

                // 公网路由的入口配置存储在 settings 中，解析 JSON 后再做精确匹配。
                let routes = sqlx::query(sqlx::AssertSqlSafe(
                    &*self.sql("SELECT settings FROM public_routes"),
                ))
                .fetch_all(&mut *connection)
                .await?;
                let route_used = routes.into_iter().any(|row| {
                    let Ok(settings) = row.try_get::<String, _>("settings") else {
                        return true;
                    };
                    let Ok(value) = serde_json::from_str::<Value>(&settings) else {
                        // 配置损坏时保守阻止删除，避免留下不可追踪的入口引用。
                        return true;
                    };
                    value
                        .get("ingress_endpoints")
                        .and_then(Value::as_array)
                        .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(id)))
                        || value
                            .get("ingress_endpoint")
                            .and_then(Value::as_str)
                            .is_some_and(|value| value == id)
                });

                let security_used = sqlx::query(sqlx::AssertSqlSafe(&*self.sql(
                    "SELECT 1 FROM ingress_security_endpoint_bindings WHERE endpoint_id=? LIMIT 1",
                )))
                .bind(id)
                .fetch_optional(&mut *connection)
                .await?
                .is_some();
                if port_group_used || route_used || security_used {
                    Ok::<EndpointDeletion, sqlx::Error>(EndpointDeletion::InUse)
                } else {
                    sqlx::query(sqlx::AssertSqlSafe(
                        &*self.sql("DELETE FROM ingress_endpoint_nodes WHERE id=?"),
                    ))
                    .bind(id)
                    .execute(&mut *connection)
                    .await?;
                    Ok::<EndpointDeletion, sqlx::Error>(EndpointDeletion::Deleted)
                }
            }
        });
        tx.commit().await?;
        Ok(result?)
    }

    pub async fn endpoint_nodes_exist(&self, ids: &[String]) -> Result<bool> {
        if ids.is_empty() {
            return Ok(true);
        }
        let rows = self.endpoint_nodes().await?;
        Ok(ids.iter().all(|id| rows.iter().any(|row| row.id == *id)))
    }

    /// 校验入口节点均已登记且处于启用状态。
    pub async fn endpoint_nodes_enabled(&self, ids: &[String]) -> Result<bool> {
        if ids.is_empty() {
            return Ok(true);
        }
        let rows = self.endpoint_nodes().await?;
        Ok(ids
            .iter()
            .all(|id| rows.iter().any(|row| row.id == *id && row.enabled)))
    }
}

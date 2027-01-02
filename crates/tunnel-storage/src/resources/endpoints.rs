//! Endpoint 入口节点登记，保存控制面地址和启用状态，不保存私钥材料。

use crate::{
    Database, DeviceKeyCipher,
    device_key::generate_client_key,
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

/// Endpoint 首次登记结果。长期凭据只在创建响应中返回一次。
pub struct EndpointCreated {
    pub node: EndpointNode,
    pub registration_key: String,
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
    /// 仅允许已登记且启用的 Endpoint 设备进入 Endpoint 控制分支。
    ///
    /// Endpoint 控制连接使用设备 UUID 作为登记节点编号。调用方仍须先通过
    /// 双向 TLS 和设备证书准入，不能仅凭 profile 自声明角色绕过此检查。
    pub async fn endpoint_is_enabled(&self, device_id: &str) -> Result<bool> {
        native_read!(self, pool, {
            Ok(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(
                &*self.sql("SELECT enabled FROM ingress_endpoint_nodes WHERE id=?"),
            ))
            .bind(device_id)
            .fetch_optional(pool)
            .await?
            .is_some_and(|enabled| enabled != 0))
        })
    }

    /// 判断设备编号是否确实属于 Endpoint 登记表，避免 Endpoint 路由操作普通客户端。
    pub async fn endpoint_is_registered(&self, device_id: &str) -> Result<bool> {
        native_read!(self, pool, {
            Ok(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(
                &*self.sql("SELECT 1 FROM ingress_endpoint_nodes WHERE id=?"),
            ))
            .bind(device_id)
            .fetch_optional(pool)
            .await?
            .is_some())
        })
    }

    /// 返回 Endpoint 是否已生成并加密保存登记密钥，不返回密钥明文。
    pub async fn endpoint_credentials_available(&self, owner: &str, id: &str) -> Result<bool> {
        native_read!(self, pool, {
            Ok(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*self.sql(
                "SELECT 1 FROM ingress_endpoint_nodes n JOIN client_keys k ON k.client_id=n.id JOIN client_owners o ON o.client_id=n.id WHERE n.id=? AND o.owner=?",
            )))
            .bind(id)
            .bind(owner)
            .fetch_optional(pool)
            .await?
            .is_some())
        })
    }

    /// 按账号读取 Endpoint，避免把其他账号的入口节点暴露到管理台。
    pub async fn endpoint_nodes_for_owner(&self, owner: &str) -> Result<Vec<EndpointNode>> {
        native_read!(self, pool, {
            let rows = sqlx::query(sqlx::AssertSqlSafe(&*self.sql(
                "SELECT n.id,n.name,n.address,n.enabled FROM ingress_endpoint_nodes n JOIN client_owners o ON o.client_id=n.id WHERE o.owner=? ORDER BY n.name,n.id",
            )))
            .bind(owner)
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

    /// 校验 Endpoint 是否属于指定账号，所有管理写操作都必须使用此边界。
    pub async fn endpoint_is_owned(&self, owner: &str, id: &str) -> Result<bool> {
        native_read!(self, pool, {
            Ok(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*self.sql(
                "SELECT 1 FROM ingress_endpoint_nodes n JOIN client_owners o ON o.client_id=n.id WHERE n.id=? AND o.owner=?",
            )))
            .bind(id)
            .bind(owner)
            .fetch_optional(pool)
            .await?
            .is_some())
        })
    }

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

    pub async fn create_endpoint_node(
        &self,
        cipher: &DeviceKeyCipher,
        owner: &str,
        mut input: EndpointInput,
    ) -> Result<EndpointCreated> {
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
        let registration_key = generate_client_key()?;
        let sealed_key = cipher.seal(&id, &registration_key)?;
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(i64::MAX as u128) as i64;
        let mut tx = self.begin_native_write().await?;
        self.lock_device_owner(&mut tx, owner).await?;
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*self.sql(
                "INSERT INTO clients(id,label,note,apply_global_security_group) VALUES(?,?,?,?)",
            )))
            .bind(&id)
            .bind(&input.name)
            .bind("Endpoint 流量入口节点")
            .bind(1_i64)
            .execute(&mut *connection)
            .await?;
            sqlx::query(sqlx::AssertSqlSafe(
                &*self.sql("INSERT INTO client_owners(client_id,owner) VALUES(?,?)"),
            ))
            .bind(&id)
            .bind(owner)
            .execute(&mut *connection)
            .await?;
            sqlx::query(sqlx::AssertSqlSafe(&*self.sql(
                "INSERT INTO client_keys(client_id,digest,sealed_key) VALUES(?,?,?)",
            )))
            .bind(&id)
            .bind(crate::pki::fingerprint(registration_key.as_bytes()))
            .bind(sealed_key)
            .execute(&mut *connection)
            .await?;
            sqlx::query(sqlx::AssertSqlSafe(&*self.sql("INSERT INTO ingress_endpoint_nodes(id,name,address,enabled,created_at) VALUES(?,?,?,?,?)")))
                .bind(&id).bind(&input.name).bind(&input.address).bind(i64::from(input.enabled)).bind(created_at)
                .execute(connection).await?;
        });
        tx.commit().await?;
        Ok(EndpointCreated {
            node: empty_runtime(id, input.name, input.address, input.enabled),
            registration_key,
        })
    }

    pub async fn update_endpoint_node(
        &self,
        owner: &str,
        id: &str,
        mut input: EndpointInput,
    ) -> Result<Option<EndpointNode>> {
        normalize(&mut input)?;
        let mut tx = self.begin_native_write().await?;
        let changed = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*self.sql(
                "UPDATE ingress_endpoint_nodes SET name=?,address=?,enabled=? WHERE id=? AND EXISTS (SELECT 1 FROM client_owners o WHERE o.client_id=ingress_endpoint_nodes.id AND o.owner=?)",
            )))
            .bind(&input.name)
            .bind(&input.address)
            .bind(i64::from(input.enabled))
            .bind(id)
            .bind(owner)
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

    pub async fn delete_endpoint_node(&self, owner: &str, id: &str) -> Result<EndpointDeletion> {
        let mut tx = self.begin_native_write().await?;
        let result = native_transaction!(&mut tx, connection, {
            let exists = sqlx::query(sqlx::AssertSqlSafe(
                &*self.sql("SELECT 1 FROM ingress_endpoint_nodes n JOIN client_owners o ON o.client_id=n.id WHERE n.id=? AND o.owner=?"),
            ))
            .bind(id)
            .bind(owner)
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
                    // Endpoint 与同编号原生设备共用证书签发链，删除登记时一并撤销设备材料。
                    for statement in [
                        "DELETE FROM device_rotation_requests WHERE device=?",
                        "DELETE FROM device_revocations WHERE device=?",
                        "DELETE FROM device_rotation_policies WHERE device=?",
                        "DELETE FROM device_runtime_extensions WHERE device=?",
                        "DELETE FROM device_access_state WHERE device=?",
                        "DELETE FROM client_certificate_bundles WHERE client_id=?",
                        "DELETE FROM device_rotation_operations WHERE device=?",
                        "DELETE FROM device_identities WHERE device=?",
                        "DELETE FROM certificates WHERE device=?",
                        "DELETE FROM client_keys WHERE client_id=?",
                        "DELETE FROM client_owners WHERE client_id=?",
                        "DELETE FROM clients WHERE id=?",
                    ] {
                        sqlx::query(sqlx::AssertSqlSafe(&*self.sql(statement)))
                            .bind(id)
                            .execute(&mut *connection)
                            .await?;
                    }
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

    /// 校验指定账号拥有的入口节点均已登记且处于启用状态。
    pub async fn endpoint_nodes_enabled_for_owner(
        &self,
        owner: &str,
        ids: &[String],
    ) -> Result<bool> {
        if ids.is_empty() {
            return Ok(true);
        }
        native_read!(self, pool, {
            let rows = sqlx::query(sqlx::AssertSqlSafe(&*self.sql(
                "SELECT n.id,n.enabled FROM ingress_endpoint_nodes n JOIN client_owners o ON o.client_id=n.id WHERE o.owner=?",
            )))
            .bind(owner)
            .fetch_all(pool)
            .await?;
            Ok(ids.iter().all(|id| {
                rows.iter().any(|row| {
                    row.try_get::<String, _>("id")
                        .is_ok_and(|value| value == *id)
                        && row
                            .try_get::<i64, _>("enabled")
                            .is_ok_and(|enabled| enabled != 0)
                })
            }))
        })
    }
}

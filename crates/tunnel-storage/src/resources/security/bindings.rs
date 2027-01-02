//! 安全组绑定的原子变更与入口策略读取。

mod access;
mod single;

use super::{AccessPolicy, AccessPolicySet, GlobalSecurityPolicy, SecurityGroup};
use crate::{
    Database,
    public_ingress::decode_route_settings,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sqlx::Row;

/// 账号映射路径与安全组编号的关联
#[derive(Serialize)]
pub struct SecurityBinding {
    pub path: String,
    pub group_id: String,
    pub bind_order: i64,
}

/// 账号客户端与安全组的关联。
#[derive(Serialize)]
pub struct SecurityClientBinding {
    pub client_id: String,
    pub group_id: String,
    pub bind_order: i64,
}

/// Endpoint 与安全组的关联。
#[derive(Serialize)]
pub struct SecurityEndpointBinding {
    pub endpoint_id: String,
    pub group_id: String,
    pub bind_order: i64,
}

/// 业务或客户端绑定的有序安全组项。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SecurityBindingSpec {
    pub group_id: String,
    pub bind_order: i64,
}

const DELETE_BINDING: &str = "DELETE FROM ingress_security_bindings WHERE owner=? AND path=?";

/// 区分绑定已变更及关联资源不可用等结果
pub enum BindingChange {
    GroupMissing,
    GroupDisabled,
    Conflict,
    Unchanged,
    Applied(Option<AccessPolicy>),
}

impl Database {
    /// 原子替换一条穿透业务的全部安全组绑定，同顺序时按 bind_order 稳定排序。
    pub async fn replace_entity_security_bindings(
        &self,
        owner: &str,
        path: &str,
        groups: &[SecurityBindingSpec],
    ) -> Result<BindingChange> {
        let mut tx = self.begin_native_security_write(owner).await?;
        for item in groups {
            let group = self
                .read_security_group_global(&mut tx, &item.group_id)
                .await?;
            if group.is_none() {
                return Ok(BindingChange::GroupMissing);
            }
        }
        let delete = self.sql("DELETE FROM ingress_security_bindings WHERE owner=? AND path=?");
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*delete))
                .bind(owner)
                .bind(path)
                .execute(connection)
                .await?;
        });
        for item in groups {
            let insert = self.sql("INSERT INTO ingress_security_bindings(owner,path,group_id,bind_order) VALUES(?,?,?,?)");
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*insert))
                    .bind(owner)
                    .bind(path)
                    .bind(&item.group_id)
                    .bind(item.bind_order)
                    .execute(connection)
                    .await?;
            });
        }
        tx.commit().await?;
        Ok(BindingChange::Applied(None))
    }

    /// 原子替换一个客户端的全部安全组绑定，同顺序时按 bind_order 稳定排序。
    pub async fn replace_security_client_bindings(
        &self,
        owner: &str,
        client_id: &str,
        groups: &[SecurityBindingSpec],
    ) -> Result<BindingChange> {
        let mut tx = self.begin_native_security_write(owner).await?;
        let owned = self.sql("SELECT 1 FROM client_owners WHERE owner=? AND client_id=?");
        let exists = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*owned))
                .bind(owner)
                .bind(client_id)
                .fetch_optional(connection)
                .await?
                .is_some()
        });
        if !exists {
            return Ok(BindingChange::GroupMissing);
        }
        for item in groups {
            let group = self
                .read_security_group_global(&mut tx, &item.group_id)
                .await?;
            if group.is_none() {
                return Ok(BindingChange::GroupMissing);
            }
        }
        let delete =
            self.sql("DELETE FROM ingress_security_client_bindings WHERE owner=? AND client_id=?");
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*delete))
                .bind(owner)
                .bind(client_id)
                .execute(connection)
                .await?;
        });
        for item in groups {
            let insert = self.sql("INSERT INTO ingress_security_client_bindings(owner,client_id,group_id,bind_order) VALUES(?,?,?,?)");
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*insert))
                    .bind(owner)
                    .bind(client_id)
                    .bind(&item.group_id)
                    .bind(item.bind_order)
                    .execute(connection)
                    .await?;
            });
        }
        tx.commit().await?;
        Ok(BindingChange::Applied(None))
    }

    /// 原子替换一个 Endpoint 的全部安全组绑定。
    pub async fn replace_security_endpoint_bindings(
        &self,
        owner: &str,
        endpoint_id: &str,
        groups: &[SecurityBindingSpec],
    ) -> Result<BindingChange> {
        let mut tx = self.begin_native_security_write(owner).await?;
        // 停用节点仍允许清除绑定，否则删除保护会让停用 Endpoint 无法解除引用。
        let endpoint = self.sql(
            "SELECT 1 FROM ingress_endpoint_nodes n JOIN client_owners o ON o.client_id=n.id \
             WHERE n.id=? AND o.owner=?",
        );
        let exists = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*endpoint))
                .bind(endpoint_id)
                .bind(owner)
                .fetch_optional(connection)
                .await?
                .is_some()
        });
        if !exists {
            return Ok(BindingChange::GroupMissing);
        }
        for item in groups {
            if self
                .read_security_group_global(&mut tx, &item.group_id)
                .await?
                .is_none()
            {
                return Ok(BindingChange::GroupMissing);
            }
        }
        let delete = self
            .sql("DELETE FROM ingress_security_endpoint_bindings WHERE owner=? AND endpoint_id=?");
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*delete))
                .bind(owner)
                .bind(endpoint_id)
                .execute(connection)
                .await?;
        });
        for item in groups {
            let insert = self.sql("INSERT INTO ingress_security_endpoint_bindings(owner,endpoint_id,group_id,bind_order) VALUES(?,?,?,?)");
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*insert))
                    .bind(owner)
                    .bind(endpoint_id)
                    .bind(&item.group_id)
                    .bind(item.bind_order)
                    .execute(connection)
                    .await?;
            });
        }
        tx.commit().await?;
        Ok(BindingChange::Applied(None))
    }

    async fn read_security_group_global(
        &self,
        tx: &mut NativeTransaction,
        id: &str,
    ) -> Result<Option<SecurityGroup>> {
        let sql = self.sql("SELECT id,name,description,enabled,global_enabled,global_order,global_forced,default_action,rules FROM ingress_security_groups WHERE id=?");
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                .bind(id)
                .fetch_optional(connection)
                .await?
        }))
    }

    /// 读取系统级全局安全组。全局策略不属于任何账号，按顺序字段和编号稳定排序。
    pub async fn global_security_policies(&self) -> Result<Vec<GlobalSecurityPolicy>> {
        let statement = self.sql(
            "SELECT id,name,description,enabled,global_enabled,global_order,global_forced,default_action,rules
             FROM ingress_security_groups
             WHERE global_enabled=1 AND enabled=1
             ORDER BY global_order,id",
        );
        let groups: Vec<SecurityGroup> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .fetch_all(pool)
                .await?
        });
        groups
            .into_iter()
            .map(|group| {
                let forced = group.config.global_forced;
                Ok(GlobalSecurityPolicy {
                    policy: AccessPolicy::compile(&group.config)?,
                    forced,
                })
            })
            .collect()
    }

    /// 读取全局组并按配置顺序组合，供系统入口使用。
    pub async fn global_access_set(&self) -> Result<Option<AccessPolicySet>> {
        let policies = self.global_security_policies().await?;
        if policies.is_empty() {
            return Ok(None);
        }
        Ok(Some(AccessPolicySet::new(
            policies.into_iter().map(|item| item.policy),
        )))
    }

    /// 查询映射当前绑定的安全组标识，活动日志写入时使用快照值。
    pub async fn activity_security_group(
        &self,
        owner: &str,
        path: &str,
    ) -> Result<Option<(String, String)>> {
        let sql = self.sql(
            "SELECT g.id,g.name FROM ingress_security_bindings b \
             JOIN ingress_security_groups g ON b.group_id=g.id \
             WHERE b.owner=? AND b.path=? ORDER BY g.global_order,b.bind_order,g.id LIMIT 1",
        );
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(path)
                .fetch_optional(pool)
                .await?
                .map(|row| {
                    Ok::<_, sqlx::Error>((
                        row.try_get_unchecked("id")?,
                        row.try_get_unchecked("name")?,
                    ))
                })
                .transpose()?
        }))
    }

    /// 列出账号下现有的映射安全组绑定
    pub async fn security_bindings(&self, owner: &str) -> Result<Vec<SecurityBinding>> {
        let statement = self.sql("SELECT b.path,b.group_id,b.bind_order FROM ingress_security_bindings b JOIN ingress_security_groups g ON g.id=b.group_id WHERE b.owner=? ORDER BY b.path,g.global_order,b.bind_order,b.group_id");
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    Ok(SecurityBinding {
                        path: row.try_get_unchecked("path")?,
                        group_id: row.try_get_unchecked("group_id")?,
                        bind_order: row.try_get_unchecked("bind_order")?,
                    })
                })
                .collect::<sqlx::Result<_>>()?
        }))
    }

    pub async fn security_client_bindings(
        &self,
        owner: &str,
    ) -> Result<Vec<SecurityClientBinding>> {
        let statement = self.sql("SELECT b.client_id,b.group_id,b.bind_order FROM ingress_security_client_bindings b JOIN ingress_security_groups g ON g.id=b.group_id WHERE b.owner=? ORDER BY b.client_id,g.global_order,b.bind_order,b.group_id");
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    Ok(SecurityClientBinding {
                        client_id: row.try_get_unchecked("client_id")?,
                        group_id: row.try_get_unchecked("group_id")?,
                        bind_order: row.try_get_unchecked("bind_order")?,
                    })
                })
                .collect::<sqlx::Result<_>>()?
        }))
    }

    /// 列出账号下 Endpoint 的安全组绑定。
    pub async fn security_endpoint_bindings(
        &self,
        owner: &str,
    ) -> Result<Vec<SecurityEndpointBinding>> {
        let statement = self.sql("SELECT b.endpoint_id,b.group_id,b.bind_order FROM ingress_security_endpoint_bindings b JOIN ingress_security_groups g ON g.id=b.group_id WHERE b.owner=? ORDER BY b.endpoint_id,g.global_order,b.bind_order,b.group_id");
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    Ok(SecurityEndpointBinding {
                        endpoint_id: row.try_get_unchecked("endpoint_id")?,
                        group_id: row.try_get_unchecked("group_id")?,
                        bind_order: row.try_get_unchecked("bind_order")?,
                    })
                })
                .collect::<sqlx::Result<_>>()?
        }))
    }

    /// 返回客户端承载的全部穿透业务路径，供客户端安全组变更时刷新运行中的监听。
    pub async fn security_client_paths(&self, owner: &str, client_id: &str) -> Result<Vec<String>> {
        let statement = self.sql(
            "SELECT path,'mapping' AS resource_type FROM native_routes WHERE owner=? AND provider=?
             UNION SELECT path,'mapping' FROM account_routes WHERE owner=? AND provider=?
             UNION SELECT id,'public' FROM public_routes WHERE owner=? AND provider=? ORDER BY path",
        );
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(client_id)
                .bind(owner)
                .bind(client_id)
                .bind(owner)
                .bind(client_id)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    let path: String = row.try_get_unchecked("path")?;
                    if row.try_get_unchecked::<String, _>("resource_type")? == "public" {
                        Ok(format!("{}{path}", crate::PublicRoute::RUNTIME_PREFIX))
                    } else {
                        Ok(path)
                    }
                })
                .collect::<sqlx::Result<_>>()?
        }))
    }

    /// 返回 Endpoint 承载的公网路由路径，供安全组变更后刷新入口策略。
    pub async fn security_endpoint_paths(&self, endpoint_id: &str) -> Result<Vec<String>> {
        // 入口节点已经支持多选，不能只查询兼容字段 ingress_endpoint 的首个节点。
        let statement = self.sql("SELECT id,settings FROM public_routes ORDER BY id");
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    let id = row.try_get_unchecked::<String, _>("id")?;
                    let settings = row.try_get_unchecked::<String, _>("settings")?;
                    let config = decode_route_settings(&settings)?;
                    Ok((config
                        .ingress_endpoints
                        .iter()
                        .any(|value| value == endpoint_id)
                        || config.ingress_endpoint.as_deref() == Some(endpoint_id))
                    .then(|| format!("{}{id}", crate::PublicRoute::RUNTIME_PREFIX)))
                })
                .filter_map(Result::transpose)
                .collect::<Result<Vec<_>>>()?
        }))
    }

    /// 删除账号内指定映射的安全组绑定并记录变更
    pub(crate) async fn remove_security_binding(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        path: &str,
    ) -> Result<()> {
        let statement = self.sql(DELETE_BINDING);
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .execute(connection)
                .await?;
        });
        Ok(())
    }
}

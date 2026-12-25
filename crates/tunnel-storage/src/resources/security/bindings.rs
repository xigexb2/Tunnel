//! 安全组绑定的原子变更与入口策略读取。

use super::{AccessPolicy, AccessPolicySet, GlobalSecurityPolicy, SecurityGroup};
use crate::{
    Database,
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
    /// 原子替换一条穿透业务的全部安全组绑定，按 bind_order 升序生效。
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

    /// 原子替换一个客户端的全部安全组绑定，按 bind_order 升序生效。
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
             WHERE b.owner=? AND b.path=?",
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
        let statement = self
            .sql("SELECT path,group_id,bind_order FROM ingress_security_bindings WHERE owner=? ORDER BY path,bind_order,group_id");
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
        let statement = self.sql("SELECT client_id,group_id,bind_order FROM ingress_security_client_bindings WHERE owner=? ORDER BY client_id,bind_order,group_id");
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

    /// 返回客户端承载的全部穿透业务路径，供客户端安全组变更时刷新运行中的监听。
    pub async fn security_client_paths(&self, owner: &str, client_id: &str) -> Result<Vec<String>> {
        let statement = self.sql(
            "SELECT path FROM native_routes WHERE owner=? AND provider=?
             UNION SELECT path FROM account_routes WHERE owner=? AND provider=? ORDER BY path",
        );
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(client_id)
                .bind(owner)
                .bind(client_id)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked("path"))
                .collect::<sqlx::Result<_>>()?
        }))
    }

    /// 在客户端自身页面维护安全组绑定，客户端必须属于当前账号。
    pub async fn update_security_client_binding(
        &self,
        owner: &str,
        client_id: &str,
        group_id: Option<&str>,
        previous_group_id: Option<Option<&str>>,
        previous_group_revision: Option<&str>,
        group_revision: Option<&str>,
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
        let query = self.sql(
            "SELECT group_id FROM ingress_security_client_bindings WHERE owner=? AND client_id=?",
        );
        let previous: Option<String> = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*query))
                .bind(owner)
                .bind(client_id)
                .fetch_optional(connection)
                .await?
                .map(|row| row.try_get_unchecked("group_id"))
                .transpose()?
        });
        let previous = previous.as_deref();
        if previous_group_id.is_some_and(|expected| previous != expected)
            || (previous.is_some() && previous != group_id && previous_group_id.is_none())
        {
            return Ok(BindingChange::Conflict);
        }
        if let (Some(id), Some(expected)) = (previous, previous_group_revision) {
            let Some(group) = self.read_security_group(&mut tx, owner, id).await? else {
                return Ok(BindingChange::GroupMissing);
            };
            if group.revision()? != expected {
                return Ok(BindingChange::Conflict);
            }
        }
        if previous == group_id {
            return Ok(BindingChange::Unchanged);
        }
        let access = if let Some(id) = group_id {
            let Some(group) = self.read_security_group(&mut tx, owner, id).await? else {
                return Ok(BindingChange::GroupMissing);
            };
            if !group.config.enabled {
                return Ok(BindingChange::GroupDisabled);
            }
            if let Some(expected) = group_revision
                && group.revision()? != expected
            {
                return Ok(BindingChange::Conflict);
            }
            Some(AccessPolicy::compile(&group.config)?)
        } else {
            None
        };
        let delete =
            self.sql("DELETE FROM ingress_security_client_bindings WHERE owner=? AND client_id=?");
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*delete))
                .bind(owner)
                .bind(client_id)
                .execute(connection)
                .await?;
        });
        if let Some(id) = group_id {
            let insert = self.sql("INSERT INTO ingress_security_client_bindings(owner,client_id,group_id) VALUES(?,?,?)");
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*insert))
                    .bind(owner)
                    .bind(client_id)
                    .bind(id)
                    .execute(connection)
                    .await?;
            });
        }
        self.audit_security(
            &mut tx,
            owner,
            client_id,
            if group_id.is_some() {
                "security_group_client_bind"
            } else {
                "security_group_client_free"
            },
            group_id.unwrap_or_default(),
        )
        .await?;
        tx.commit().await?;
        Ok(BindingChange::Applied(access))
    }

    /// 在同事务校验账号归属并保存新的映射安全组绑定
    pub async fn update_security_binding(
        &self,
        owner: &str,
        path: &str,
        group_id: Option<&str>,
        previous_group_id: Option<Option<&str>>,
        previous_group_revision: Option<&str>,
        group_revision: Option<&str>,
    ) -> Result<BindingChange> {
        let mut tx = self.begin_native_security_write(owner).await?;
        let statement =
            self.sql("SELECT group_id FROM ingress_security_bindings WHERE owner=? AND path=?");
        let previous: Option<String> = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_optional(connection)
                .await?
                .map(|row| row.try_get_unchecked("group_id"))
                .transpose()?
        });
        let previous = previous.as_deref();
        // 已有绑定的换组和解绑都必须确认原组，避免覆盖同时生效的保护。
        let stale = previous_group_id.is_some_and(|expected| previous != expected);
        let unconfirmed_change =
            previous.is_some() && previous != group_id && previous_group_id.is_none();
        if stale || unconfirmed_change {
            return Ok(BindingChange::Conflict);
        }
        if let (Some(id), Some(expected)) = (previous, previous_group_revision) {
            let Some(group) = self.read_security_group(&mut tx, owner, id).await? else {
                return Ok(BindingChange::GroupMissing);
            };
            if group.revision()? != expected {
                return Ok(BindingChange::Conflict);
            }
        }
        if previous == group_id {
            return Ok(BindingChange::Unchanged);
        }
        let access = if let Some(id) = group_id {
            let Some(group) = self.read_security_group(&mut tx, owner, id).await? else {
                return Ok(BindingChange::GroupMissing);
            };
            if !group.config.enabled {
                return Ok(BindingChange::GroupDisabled);
            }
            if let Some(expected) = group_revision
                && group.revision()? != expected
            {
                return Ok(BindingChange::Conflict);
            }
            Some(AccessPolicy::compile(&group.config)?)
        } else {
            None
        };
        self.remove_security_binding(&mut tx, owner, path).await?;
        let action = if let Some(id) = group_id {
            let statement = self
                .sql("INSERT INTO ingress_security_bindings(owner,path,group_id) VALUES(?,?,?)");
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*statement))
                    .bind(owner)
                    .bind(path)
                    .bind(id)
                    .execute(connection)
                    .await?;
            });
            "security_group_bind"
        } else {
            "security_group_free"
        };
        let group = group_id.or(previous).unwrap_or_default();
        self.audit_security(&mut tx, owner, path, action, group)
            .await?;
        tx.commit().await?;
        Ok(BindingChange::Applied(access))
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

    /// 为指定映射读取当前访问控制策略，供新连接准入使用
    pub async fn route_access_set(
        &self,
        owner: &str,
        path: &str,
    ) -> Result<Option<AccessPolicySet>> {
        let mapping = self.mapping(owner, path).await?;
        // 客户端开关与穿透业务开关共同决定是否应用全局安全组，强制全局组可覆盖两者。
        let client_apply_global = if let Some(row) = mapping.as_ref() {
            let statement = self.sql("SELECT apply_global_security_group FROM clients WHERE id=?");
            native_read!(self, pool, {
                sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*statement))
                    .bind(&row.provider)
                    .fetch_optional(pool)
                    .await?
                    .map_or(true, |value| value != 0)
            })
        } else {
            true
        };
        let global_statement = self.sql(
            "SELECT id,name,description,enabled,global_enabled,global_order,global_forced,default_action,rules
             FROM ingress_security_groups WHERE global_enabled=1 AND enabled=1 ORDER BY global_order,id",
        );
        let globals: Vec<SecurityGroup> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*global_statement))
                .fetch_all(pool)
                .await?
        });
        let mut global = Vec::new();
        let apply_global = mapping
            .as_ref()
            .is_none_or(|row| row.apply_global_security_group && client_apply_global);
        for group in globals {
            // 强制全局组始终参与求值，普通全局组遵循业务和客户端的开关。
            if apply_global || group.config.global_forced {
                global.push(AccessPolicy::compile(&group.config)?);
            }
        }

        let mut client = Vec::new();
        let mut route = Vec::new();
        if let Some(row) = mapping {
            if row.apply_client_security_group {
                let statement = self.sql(
                    "SELECT g.id,g.name,g.description,g.enabled,g.global_enabled,g.global_order,g.global_forced,g.default_action,g.rules
                     FROM ingress_security_client_bindings b JOIN ingress_security_groups g ON b.group_id=g.id
                     WHERE b.owner=? AND b.client_id=? AND g.enabled=1 ORDER BY b.bind_order,g.global_order,g.id",
                );
                let groups: Vec<SecurityGroup> = native_read!(self, pool, {
                    sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                        .bind(owner)
                        .bind(&row.provider)
                        .fetch_all(pool)
                        .await?
                });
                for group in groups {
                    client.push(AccessPolicy::compile(&group.config)?);
                }
            }
            let statement = self.sql(
                "SELECT g.id,g.name,g.description,g.enabled,g.global_enabled,g.global_order,g.global_forced,g.default_action,g.rules
                 FROM ingress_security_bindings b JOIN ingress_security_groups g ON b.group_id=g.id
                 WHERE b.owner=? AND b.path=? AND g.enabled=1 ORDER BY b.bind_order,g.global_order,g.id",
            );
            let groups: Vec<SecurityGroup> = native_read!(self, pool, {
                sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                    .bind(owner)
                    .bind(path)
                    .fetch_all(pool)
                    .await?
            });
            for group in groups {
                route.push(AccessPolicy::compile(&group.config)?);
            }
        }
        let set = AccessPolicySet::from_layers([global, client, route]);
        if set.is_empty() {
            return Ok(None);
        }
        Ok(Some(set))
    }

    /// 为既有入口返回保留分层语义的单策略适配。
    pub async fn route_access(&self, owner: &str, path: &str) -> Result<Option<AccessPolicy>> {
        Ok(self
            .route_access_set(owner, path)
            .await?
            .map(|set| set.as_policy()))
    }

    /// 全局安全组优先于具体路径绑定，禁用安全组不会参与求值。
    pub async fn global_access(&self, _owner: &str) -> Result<Option<AccessPolicy>> {
        let statement = self.sql("SELECT id,name,description,enabled,global_enabled,global_order,global_forced,default_action,rules FROM ingress_security_groups WHERE global_enabled=1 AND enabled=1 ORDER BY global_order,id");
        let groups: Vec<SecurityGroup> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .fetch_all(pool)
                .await?
        });
        if groups.is_empty() {
            return Ok(None);
        }
        let policies = groups
            .into_iter()
            .map(|group| AccessPolicy::compile(&group.config))
            .collect::<Result<Vec<_>>>()?;
        Ok(Some(AccessPolicySet::new(policies).as_policy()))
    }

    /// 读取客户端显式绑定策略，全局安全组优先。
    pub async fn client_access(
        &self,
        owner: &str,
        client_id: &str,
    ) -> Result<Option<AccessPolicy>> {
        let statement = self.sql("SELECT g.id,g.name,g.description,g.enabled,g.global_enabled,g.global_order,g.global_forced,g.default_action,g.rules FROM ingress_security_client_bindings b JOIN ingress_security_groups g ON b.group_id=g.id WHERE b.owner=? AND b.client_id=? AND g.enabled=1 ORDER BY b.bind_order,g.global_order,g.id");
        let groups: Vec<SecurityGroup> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(client_id)
                .fetch_all(pool)
                .await?
        });
        if groups.is_empty() {
            return Ok(None);
        }
        let policies = groups
            .into_iter()
            .map(|group| AccessPolicy::compile(&group.config))
            .collect::<Result<Vec<_>>>()?;
        Ok(Some(AccessPolicySet::new(policies).as_policy()))
    }
}

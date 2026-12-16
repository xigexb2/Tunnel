//! 安全组绑定的原子变更与入口策略读取。

use super::{AccessPolicy, SecurityGroup};
use crate::{
    Database,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::Result;
use serde::Serialize;
use sqlx::Row;

/// 账号映射路径与安全组编号的关联
#[derive(Serialize)]
pub struct SecurityBinding {
    pub path: String,
    pub group_id: String,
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
    /// 查询映射当前绑定的安全组标识，活动日志写入时使用快照值。
    pub async fn activity_security_group(
        &self,
        owner: &str,
        path: &str,
    ) -> Result<Option<(String, String)>> {
        let sql = self.sql(
            "SELECT g.id,g.name FROM ingress_security_bindings b \
             JOIN ingress_security_groups g ON b.owner=g.owner AND b.group_id=g.id \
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
            .sql("SELECT path,group_id FROM ingress_security_bindings WHERE owner=? ORDER BY path");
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
                    })
                })
                .collect::<sqlx::Result<_>>()?
        }))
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
    pub async fn route_access(&self, owner: &str, path: &str) -> Result<Option<AccessPolicy>> {
        // 保留缺少组记录的绑定，使数据不完整时读取失败并拒绝接入。
        let statement = self.sql(
            "SELECT g.id,g.name,g.description,g.enabled,g.default_action,g.rules
             FROM ingress_security_bindings b LEFT JOIN ingress_security_groups g
             ON b.owner=g.owner AND b.group_id=g.id WHERE b.owner=? AND b.path=?",
        );
        let group: Option<SecurityGroup> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_optional(pool)
                .await?
        });
        group
            .map(|group| AccessPolicy::compile(&group.config))
            .transpose()
    }
}

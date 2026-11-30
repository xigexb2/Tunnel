//! 安全组绑定的原子变更与入口策略读取。

use super::{AccessPolicy, SecurityGroup};
use crate::Database;
use anyhow::Result;
use serde::Serialize;
use sqlx::{Any, FromRow, Transaction};

#[derive(FromRow, Serialize)]
pub struct SecurityBinding {
    pub path: String,
    pub group_id: String,
}

pub enum BindingChange {
    GroupMissing,
    GroupDisabled,
    Conflict,
    Unchanged,
    Applied(Option<AccessPolicy>),
}

impl Database {
    pub async fn security_bindings(&self, owner: &str) -> Result<Vec<SecurityBinding>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT path,group_id FROM ingress_security_bindings WHERE owner=? ORDER BY path",
        ))
        .bind(owner)
        .fetch_all(self.read_pool())
        .await?)
    }

    pub async fn update_security_binding(
        &self,
        owner: &str,
        path: &str,
        group_id: Option<&str>,
        previous_group_id: Option<Option<&str>>,
        previous_group_revision: Option<&str>,
        group_revision: Option<&str>,
    ) -> Result<BindingChange> {
        let mut tx = self.begin_security_write(owner).await?;
        let previous: Option<String> = sqlx::query_scalar(
            &self.sql("SELECT group_id FROM ingress_security_bindings WHERE owner=? AND path=?"),
        )
        .bind(owner)
        .bind(path)
        .fetch_optional(&mut **tx)
        .await?;
        let previous = previous.as_deref();
        // 已有绑定的换组和解绑都必须确认原组，避免覆盖同时生效的保护。
        let stale = previous_group_id.is_some_and(|expected| previous != expected);
        let unconfirmed_change =
            previous.is_some() && previous != group_id && previous_group_id.is_none();
        if stale || unconfirmed_change {
            return Ok(BindingChange::Conflict);
        }
        if let (Some(id), Some(expected)) = (previous, previous_group_revision) {
            let Some(group) = self.read_security_group(&mut **tx, owner, id).await? else {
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
            let Some(group) = self.read_security_group(&mut **tx, owner, id).await? else {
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
        let action =
            if let Some(id) = group_id {
                sqlx::query(&self.sql(
                    "INSERT INTO ingress_security_bindings(owner,path,group_id) VALUES(?,?,?)",
                ))
                .bind(owner)
                .bind(path)
                .bind(id)
                .execute(&mut **tx)
                .await?;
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

    // 映射删除和安全组绑定使用相同的数据库写入顺序。
    pub(crate) async fn delete_route_with_binding(
        &self,
        statement: &'static str,
        owner: &str,
        path: &str,
    ) -> Result<bool> {
        let mapping = self.mapping(owner, path).await?;
        self.delete_route_with_binding_key(statement, owner, path, path, mapping.as_ref())
            .await
    }

    pub(crate) async fn delete_route_with_binding_key(
        &self,
        statement: &'static str,
        owner: &str,
        key: &str,
        path: &str,
        retired_mapping: Option<&crate::Mapping>,
    ) -> Result<bool> {
        let mut tx = self.begin_security_write(owner).await?;
        let removed = sqlx::query(&self.sql(statement))
            .bind(owner)
            .bind(key)
            .execute(&mut **tx)
            .await?
            .rows_affected()
            == 1;
        if removed {
            self.remove_security_binding(&mut tx, owner, path).await?;
            if let Some(retired_mapping) = retired_mapping {
                self.remove_mapping_bandwidth(&mut tx, owner, path).await?;
                self.record_mapping_delete(&mut tx, owner, retired_mapping)
                    .await?;
            }
        }
        tx.commit().await?;
        Ok(removed)
    }

    pub(crate) async fn remove_security_binding(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        path: &str,
    ) -> Result<()> {
        sqlx::query(&self.sql("DELETE FROM ingress_security_bindings WHERE owner=? AND path=?"))
            .bind(owner)
            .bind(path)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }

    pub async fn route_access(&self, owner: &str, path: &str) -> Result<Option<AccessPolicy>> {
        // 保留缺少组记录的绑定，使数据不完整时读取失败并拒绝接入。
        let group: Option<SecurityGroup> = sqlx::query_as(&self.sql(
            "SELECT g.id,g.name,g.description,g.enabled,g.default_action,g.rules
             FROM ingress_security_bindings b LEFT JOIN ingress_security_groups g
             ON b.owner=g.owner AND b.group_id=g.id WHERE b.owner=? AND b.path=?",
        ))
        .bind(owner)
        .bind(path)
        .fetch_optional(self.read_pool())
        .await?;
        group
            .map(|group| AccessPolicy::compile(&group.config))
            .transpose()
    }
}

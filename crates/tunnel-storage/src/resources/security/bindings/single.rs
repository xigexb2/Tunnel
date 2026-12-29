//! 单组绑定的版本校验与写入。

use super::{AccessPolicy, BindingChange};
use crate::{Database, repository::native_transaction};
use anyhow::Result;
use sqlx::Row;

impl Database {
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
            "SELECT group_id FROM ingress_security_client_bindings WHERE owner=? AND client_id=? LIMIT 2",
        );
        let previous: Vec<String> = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*query))
                .bind(owner)
                .bind(client_id)
                .fetch_all(connection)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked("group_id"))
                .collect::<sqlx::Result<_>>()?
        });
        // 单组调用不能确认多组的完整顺序，拒绝覆盖其他关联。
        if previous.len() > 1 {
            return Ok(BindingChange::Conflict);
        }
        let previous = previous.first().map(String::as_str);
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
        let statement = self
            .sql("SELECT group_id FROM ingress_security_bindings WHERE owner=? AND path=? LIMIT 2");
        let previous: Vec<String> = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_all(connection)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked("group_id"))
                .collect::<sqlx::Result<_>>()?
        });
        // 单组调用不能确认多组的完整顺序，拒绝覆盖其他关联。
        if previous.len() > 1 {
            return Ok(BindingChange::Conflict);
        }
        let previous = previous.first().map(String::as_str);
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
}

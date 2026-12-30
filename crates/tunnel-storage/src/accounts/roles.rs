//! 账号与内置角色的显式绑定。

use anyhow::{Context, Result};

use crate::{Account, Database, repository::native_transaction};

/// 角色绑定的持久化结果。
pub enum RoleChange {
    Applied(Account),
    Missing,
    Conflict,
    Protected,
}

const ACCOUNT: &str = "SELECT a.username,a.role,a.password,a.must_change,\
    COALESCE(s.enabled,1) AS access_enabled,COALESCE(s.revision,0) AS access_revision\
    FROM accounts a LEFT JOIN account_access_state s ON s.owner=a.username\
    WHERE a.username=?";

impl Database {
    /// 按账号版本绑定角色，同时提升认证修订使已有会话失效。
    pub async fn set_account_role(
        &self,
        username: &str,
        role: &str,
        expected_revision: i64,
    ) -> Result<RoleChange> {
        let mut tx = self.begin_native_write().await?;
        let lock = self.sql("UPDATE accounts SET role=role WHERE username=?");
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*lock))
                .bind(username)
                .execute(connection)
                .await?;
        });
        let query = self.sql(ACCOUNT);
        let current = native_transaction!(&mut tx, connection, {
            sqlx::query_as::<_, Account>(sqlx::AssertSqlSafe(&*query))
                .bind(username)
                .fetch_optional(connection)
                .await?
        });
        let Some(current) = current else {
            return Ok(RoleChange::Missing);
        };
        if username == "admin" && role != "admin" {
            return Ok(RoleChange::Protected);
        }
        if current.revision != expected_revision {
            return Ok(RoleChange::Conflict);
        }
        if current.role != role {
            let update = self.sql("UPDATE accounts SET role=? WHERE username=?");
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*update))
                    .bind(role)
                    .bind(username)
                    .execute(connection)
                    .await?;
            });
            let revision = current.revision.checked_add(1).context("账号版本超限")?;
            let update_access =
                self.sql("UPDATE account_access_state SET revision=? WHERE owner=?");
            let affected = native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*update_access))
                    .bind(revision)
                    .bind(username)
                    .execute(connection)
                    .await?
                    .rows_affected()
            });
            if affected == 0 {
                let insert_access = self
                    .sql("INSERT INTO account_access_state(owner,enabled,revision) VALUES(?,?,?)");
                native_transaction!(&mut tx, connection, {
                    sqlx::query(sqlx::AssertSqlSafe(&*insert_access))
                        .bind(username)
                        .bind(i64::from(current.enabled))
                        .bind(revision)
                        .execute(connection)
                        .await?;
                });
            }
        }
        let updated = native_transaction!(&mut tx, connection, {
            sqlx::query_as::<_, Account>(sqlx::AssertSqlSafe(&*query))
                .bind(username)
                .fetch_one(connection)
                .await?
        });
        tx.commit().await?;
        Ok(RoleChange::Applied(updated))
    }
}

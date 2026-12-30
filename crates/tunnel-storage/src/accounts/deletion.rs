//! 账号删除及关联资源保护。

use anyhow::Result;

use crate::{Database, repository::native_transaction};

/// 账号删除的持久化结果。
pub enum AccountDeletion {
    Deleted,
    Missing,
    Protected,
    Referenced,
}

const REFERENCES: &[&str] = &[
    "SELECT 1 FROM client_owners WHERE owner=? LIMIT 1",
    "SELECT 1 FROM account_routes WHERE owner=? LIMIT 1",
    "SELECT 1 FROM native_routes WHERE owner=? LIMIT 1",
    "SELECT 1 FROM public_domains WHERE owner=? LIMIT 1",
    "SELECT 1 FROM public_routes WHERE owner=? LIMIT 1",
    "SELECT 1 FROM notification_rules WHERE owner=? LIMIT 1",
    "SELECT 1 FROM notification_channels WHERE owner=? LIMIT 1",
    "SELECT 1 FROM ddns_tasks WHERE owner=? LIMIT 1",
    "SELECT 1 FROM ddns_provider_credentials WHERE owner=? LIMIT 1",
    "SELECT 1 FROM ingress_security_groups WHERE owner=? LIMIT 1",
    "SELECT 1 FROM ssh_gateway_identities WHERE owner=? LIMIT 1",
];

const CLEANUP: &[&str] = &[
    "DELETE FROM account_totp_recovery WHERE owner=?",
    "DELETE FROM account_totp WHERE owner=?",
    "DELETE FROM account_target_presets WHERE owner=?",
    "DELETE FROM account_access_state WHERE owner=?",
    "DELETE FROM accounts WHERE username=?",
];

impl Database {
    /// 只删除没有资源归属的账号，避免删除操作隐式转移或丢失业务资源。
    pub async fn delete_account(&self, username: &str) -> Result<AccountDeletion> {
        let mut tx = self.begin_native_write().await?;
        let lock = self.sql("UPDATE accounts SET role=role WHERE username=?");
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*lock))
                .bind(username)
                .execute(connection)
                .await?;
        });
        let role = native_transaction!(&mut tx, connection, {
            sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(
                self.sql("SELECT role FROM accounts WHERE username=?"),
            ))
            .bind(username)
            .fetch_optional(connection)
            .await?
        });
        let Some(role) = role else {
            return Ok(AccountDeletion::Missing);
        };
        if username == "admin" || role == "admin" {
            return Ok(AccountDeletion::Protected);
        }
        for statement in REFERENCES {
            let exists = native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(statement)))
                    .bind(username)
                    .fetch_optional(connection)
                    .await?
                    .is_some()
            });
            if exists {
                return Ok(AccountDeletion::Referenced);
            }
        }
        for statement in CLEANUP {
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(statement)))
                    .bind(username)
                    .execute(connection)
                    .await?;
            });
        }
        tx.commit().await?;
        Ok(AccountDeletion::Deleted)
    }
}

//! XTCP 备用路径关联已有 STCP 访问者授权。

use crate::{
    Database,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::{Result, ensure};
use sqlx::Row;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS managed_visitor_xtcp_fallback (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, visitor VARCHAR(36) NOT NULL,
    fallback_path VARCHAR(128) NOT NULL,
    PRIMARY KEY(owner,path,visitor),
    FOREIGN KEY(owner,path,visitor) REFERENCES visitor_access(owner,path,visitor) ON DELETE CASCADE,
    FOREIGN KEY(owner,fallback_path) REFERENCES account_routes(owner,path) ON DELETE CASCADE
);
"#;

impl Database {
    /// 每次回退都读取路径，网关随后校验双方的当前租约和访问状态。
    pub async fn xtcp_fallback_path(
        &self,
        (owner, path, visitor): (&str, &str, &str),
    ) -> Result<Option<String>> {
        let sql = self.sql("SELECT fallback_path FROM managed_visitor_xtcp_fallback WHERE owner=? AND path=? AND visitor=?");
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(path)
                .bind(visitor)
                .fetch_optional(pool)
                .await?
                .map(|row| row.try_get_unchecked(0))
                .transpose()?
        }))
    }

    /// 在访问授权事务内保存或移除 XTCP 的 STCP 回退路径
    pub(super) async fn save_xtcp_fallback(
        &self,
        tx: &mut NativeTransaction,
        (owner, path, visitor): (&str, &str, &str),
        fallback: Option<&str>,
    ) -> Result<()> {
        if let Some(fallback) = fallback {
            let allowed = native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "SELECT 1 FROM account_routes r JOIN visitor_access a ON a.owner=r.owner AND a.path=r.path
                 JOIN managed_visitor_endpoints e ON e.owner=a.owner AND e.path=a.path AND e.visitor=a.visitor
                 WHERE r.owner=? AND r.path=? AND a.visitor=? AND r.kind='stcp'
                   AND r.enabled=1 AND a.enabled=1 AND a.listen_addr<>'' AND r.provider<>a.visitor",
                )))
                .bind(owner)
                .bind(fallback)
                .bind(visitor)
                .fetch_optional(connection)
                .await?
                .is_some()
            });
            ensure!(allowed, "备用路径须为同一设备已启用的托管 STCP 访问");
        }
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "DELETE FROM managed_visitor_xtcp_fallback WHERE owner=? AND path=? AND visitor=?",
            )))
            .bind(owner)
            .bind(path)
            .bind(visitor)
            .execute(&mut *connection)
            .await?;
            if let Some(fallback) = fallback {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "INSERT INTO managed_visitor_xtcp_fallback(owner,path,visitor,fallback_path) VALUES(?,?,?,?)",
                )))
                .bind(owner)
                .bind(path)
                .bind(visitor)
                .bind(fallback)
                .execute(connection)
                .await?;
            }
        });
        Ok(())
    }
}

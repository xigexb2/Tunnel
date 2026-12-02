//! 原生映射仅在启用期间占用业务端口。

use crate::repository::{NativeTransaction, native_transaction};
use crate::{Database, Mapping};
use anyhow::{Context, Result};

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS native_port_claims (
    kind VARCHAR(8) NOT NULL, port BIGINT NOT NULL CHECK(port BETWEEN 1 AND 65535),
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL,
    PRIMARY KEY(kind,port), UNIQUE(owner,path),
    FOREIGN KEY(owner,path) REFERENCES native_routes(owner,path) ON DELETE CASCADE
);
"#;

impl Database {
    pub(super) async fn sync_native_port_claim(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        row: &Mapping,
    ) -> Result<()> {
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("DELETE FROM native_port_claims WHERE owner=? AND path=?"),
            ))
            .bind(owner)
            .bind(&row.path)
            .execute(connection)
            .await?;
        });
        if row.enabled {
            let port = row.port.context("原生映射缺少端口")?;
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "INSERT INTO native_port_claims(kind,port,owner,path) VALUES(?,?,?,?)",
                )))
                .bind(&row.kind)
                .bind(i64::from(port))
                .bind(owner)
                .bind(&row.path)
                .execute(connection)
                .await
                .context("无法登记原生映射活动端口")?;
            });
        }
        Ok(())
    }
}

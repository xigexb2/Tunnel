//! 原生映射仅在启用期间占用业务端口。

use crate::repository::{NativeTransaction, native_transaction};
use crate::{Backend, Database, Mapping};
use anyhow::{Context, Result, ensure};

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
            self.lock_pool_port(tx, port).await?;
            let occupied = self.sql(match self.backend {
                Backend::Sqlite => {
                    "SELECT p.port FROM public_web_ports p JOIN public_routes r ON r.id=p.route_id
                     WHERE p.protocol=? AND p.port=? AND r.enabled=1 LIMIT 1"
                }
                Backend::Mysql | Backend::Postgres => {
                    "SELECT p.port FROM public_web_ports p JOIN public_routes r ON r.id=p.route_id
                     WHERE p.protocol=? AND p.port=? AND r.enabled=1 LIMIT 1 FOR UPDATE"
                }
            });
            let used_by_web = native_transaction!(tx, connection, {
                sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*occupied))
                    .bind(&row.kind)
                    .bind(i64::from(port))
                    .fetch_optional(connection)
                    .await?
                    .is_some()
            });
            ensure!(!used_by_web, "该端口的传输协议已被 Web 业务占用");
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

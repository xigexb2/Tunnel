//! 仅持久化显式压缩策略。没有记录时继承提供端设置。

use crate::repository::{NativeTransaction, native_transaction};
use crate::{Database, Mapping};
use anyhow::Result;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS account_route_relay_compression (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, enabled BIGINT NOT NULL,
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner,path) REFERENCES account_routes(owner,path) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS native_route_relay_compression (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, enabled BIGINT NOT NULL,
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner,path) REFERENCES native_routes(owner,path) ON DELETE CASCADE
);";

pub(super) fn decode(enabled: i64) -> Result<Option<bool>, sqlx::Error> {
    match enabled {
        -1 => Ok(None),
        0 => Ok(Some(false)),
        1 => Ok(Some(true)),
        _ => Err(sqlx::Error::Protocol("工作中继压缩策略无效".into())),
    }
}

impl Database {
    pub(super) async fn store_relay_compression(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        mapping: &Mapping,
    ) -> Result<()> {
        let table = if mapping.port.is_some() {
            "native_route_relay_compression"
        } else {
            "account_route_relay_compression"
        };
        let delete = format!("DELETE FROM {table} WHERE owner=? AND path=?");
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*self.adapt_sql(&delete)))
                .bind(owner)
                .bind(&mapping.path)
                .execute(connection)
                .await?;
        });
        if let Some(enabled) = mapping.relay_compression {
            let insert = format!("INSERT INTO {table}(owner,path,enabled) VALUES(?,?,?)");
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(&*self.adapt_sql(&insert)))
                    .bind(owner)
                    .bind(&mapping.path)
                    .bind(i64::from(enabled))
                    .execute(connection)
                    .await?;
            });
        }
        Ok(())
    }
}

//! 原生映射目标的扩展配置与主记录在同一事务中保存。

use crate::{
    Database, Mapping,
    repository::{NativeTransaction, native_transaction},
};
use anyhow::Result;
use tunnel_protocol::target::TargetSettings;

pub(super) const INLINE_AUTHORITY_LIMIT: usize = 80;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS native_route_targets (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL,
    authority VARCHAR(261) NOT NULL, settings TEXT NOT NULL,
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner,path) REFERENCES native_routes(owner,path) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS mapping_assignment_targets (
    device VARCHAR(36) NOT NULL, resource VARCHAR(128) NOT NULL,
    authority VARCHAR(261) NOT NULL,
    PRIMARY KEY(device,resource),
    FOREIGN KEY(device,resource) REFERENCES mapping_device_assignments(device,resource) ON DELETE CASCADE
);";

/// 历史字段宽度固定，完整域名使用具有同一主键的扩展记录。
pub(super) fn legacy_authority(authority: &str) -> &str {
    if authority.len() <= INLINE_AUTHORITY_LIMIT {
        authority
    } else {
        "127.0.0.1:0"
    }
}

pub(super) fn decode(value: &str) -> Result<TargetSettings, sqlx::Error> {
    serde_json::from_str(value).map_err(|source| sqlx::Error::ColumnDecode {
        index: "target_settings".to_owned(),
        source: Box::new(source),
    })
}

impl Database {
    pub(super) async fn save_native_target(
        &self,
        transaction: &mut NativeTransaction,
        owner: &str,
        mapping: &Mapping,
    ) -> Result<()> {
        native_transaction!(transaction, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("DELETE FROM native_route_targets WHERE owner=? AND path=?"),
            ))
            .bind(owner)
            .bind(&mapping.path)
            .execute(connection)
            .await?;
        });
        let settings = mapping.target_settings();
        if settings.is_empty() && mapping.target.len() <= INLINE_AUTHORITY_LIMIT {
            return Ok(());
        }
        let settings = serde_json::to_string(&settings)?;
        native_transaction!(transaction, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO native_route_targets(owner,path,authority,settings) VALUES(?,?,?,?)",
            )))
            .bind(owner)
            .bind(&mapping.path)
            .bind(&mapping.target)
            .bind(&settings)
            .execute(connection)
            .await?;
        });
        Ok(())
    }
}

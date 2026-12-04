//! 保存映射实际配置与删除边界，为回滚提供历史版本。

use super::{Database, Mapping, MappingChange};
use crate::repository::{NativeTransaction, native_read, native_transaction};
use crate::{Backend, configuration_history::ResourceKind};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use uuid::Uuid;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS mapping_config_versions (
    owner VARCHAR(64) NOT NULL, path VARCHAR(128) NOT NULL, revision BIGINT NOT NULL,
    operation_id VARCHAR(36) NOT NULL, action VARCHAR(32) NOT NULL,
    saved_at BIGINT NOT NULL, mapping TEXT NOT NULL,
    PRIMARY KEY(owner,path,revision)
);
"#;

const SELECT: &str = "SELECT v.revision,v.operation_id,v.action,v.saved_at,v.mapping \
    FROM mapping_config_versions v WHERE v.owner=? AND v.path=? AND v.action<>'delete' \
    AND v.revision>COALESCE((SELECT MAX(d.revision) FROM mapping_config_versions d \
      WHERE d.owner=v.owner AND d.path=v.path AND d.action='delete'),0)";
const ROLLBACK: &str = "rollback";
pub(crate) const UPGRADE_VERSION: i64 = 21;

// 只回填有实际路由的已应用版本，重试时保留已写入的快照。
pub(crate) const BACKFILL: &str = "INSERT INTO mapping_config_versions(owner,path,revision,operation_id,action,saved_at,mapping) \
    SELECT c.owner,c.path,c.desired_revision,c.operation_id,'baseline', \
      (SELECT started_at FROM tunnel_schema_versions WHERE version=21),c.desired \
    FROM mapping_config_changes c \
    WHERE c.phase='applied' AND c.desired_revision=c.applied_revision AND c.applied_revision>0 \
    AND (EXISTS(SELECT 1 FROM native_routes n WHERE n.owner=c.owner AND n.path=c.path AND n.enabled=1) \
      OR EXISTS(SELECT 1 FROM account_routes a WHERE a.owner=c.owner AND a.path=c.path AND a.enabled=1)) \
    AND NOT EXISTS(SELECT 1 FROM mapping_config_versions v \
      WHERE v.owner=c.owner AND v.path=c.path AND v.revision=c.applied_revision)";

#[derive(Serialize)]
pub struct MappingVersion {
    pub revision: String,
    pub operation_id: Option<Uuid>,
    pub action: String,
    pub saved_at: i64,
    pub mapping: Mapping,
}

macro_rules! mapping_version_row {
    ($driver_row:ty, $text:expr) => {
        impl FromRow<'_, $driver_row> for MappingVersion {
            fn from_row(value: &$driver_row) -> sqlx::Result<Self> {
                let operation = $text(value, "operation_id")?;
                Ok(Self {
                    revision: value.try_get::<i64, _>("revision")?.to_string(),
                    operation_id: (!operation.is_empty())
                        .then(|| Uuid::parse_str(&operation))
                        .transpose()
                        .map_err(|error| sqlx::Error::Decode(Box::new(error)))?,
                    action: $text(value, "action")?,
                    saved_at: value.try_get("saved_at")?,
                    mapping: crate::decode_persisted_route(&$text(value, "mapping")?)
                        .map_err(|error| sqlx::Error::Decode(Box::new(error)))?,
                })
            }
        }
    };
}

mapping_version_row!(SqliteRow, SqliteRow::try_get::<String, _>);
mapping_version_row!(PgRow, PgRow::try_get::<String, _>);
mapping_version_row!(MySqlRow, MySqlRow::try_get_unchecked::<String, _>);

impl Database {
    pub async fn mapping_versions(&self, owner: &str, path: &str) -> Result<Vec<MappingVersion>> {
        let query = format!("{SELECT} ORDER BY v.revision DESC LIMIT 64");
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*self.adapt_sql(&query)))
                .bind(owner)
                .bind(path)
                .fetch_all(pool)
                .await?
        }))
    }

    pub async fn mapping_version(
        &self,
        owner: &str,
        path: &str,
        revision: i64,
    ) -> Result<Option<MappingVersion>> {
        let query = format!("{SELECT} AND v.revision=?");
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*self.adapt_sql(&query)))
                .bind(owner)
                .bind(path)
                .bind(revision)
                .fetch_optional(pool)
                .await?
        }))
    }

    pub async fn mapping_rollback_matches(
        &self,
        change: &MappingChange,
        revision: i64,
    ) -> Result<bool> {
        let operation = self
            .configuration_operation(&change.owner, &change.version.operation_id.to_string())
            .await?;
        Ok(operation.is_some_and(|event| {
            event.action == ROLLBACK && event.result.parse::<i64>().ok() == Some(revision)
        }))
    }

    /// 同事务保存回滚来源。重放时可区分回滚与普通更新。
    pub async fn queue_mapping_rollback(
        &self,
        owner: &str,
        expected: i64,
        target: i64,
        desired: &Mapping,
    ) -> Result<Option<MappingChange>> {
        let mut tx = self.begin_native_write().await?;
        let Some(change) = self
            .queue_mapping_change_in(&mut tx, owner, Some(expected), desired, ROLLBACK)
            .await?
        else {
            return Ok(None);
        };
        let affected = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE configuration_events SET result=? WHERE owner=? AND operation_id=? \
             AND kind='mapping' AND action='rollback' AND phase='persisted' AND session=''",
            )))
            .bind(target.to_string())
            .bind(owner)
            .bind(change.version.operation_id.to_string())
            .execute(connection)
            .await?
            .rows_affected()
        });
        ensure!(affected == 1, "回滚来源记录缺失");
        tx.commit().await?;
        Ok(Some(change))
    }

    /// 在首次升级后的生效事务中保留已存在的实际版本。
    pub(super) async fn save_mapping_baseline(
        &self,
        tx: &mut NativeTransaction,
        change: &MappingChange,
        previous: &Mapping,
    ) -> Result<()> {
        if !previous.enabled || change.applied_revision <= 0 {
            return Ok(());
        }
        let statement = self.sql(
            "SELECT revision FROM mapping_config_versions WHERE owner=? AND path=? AND revision=?",
        );
        let recorded = native_transaction!(tx, connection, {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*statement))
                .bind(&change.owner)
                .bind(&previous.path)
                .bind(change.applied_revision)
                .fetch_optional(connection)
                .await?
        });
        if recorded.is_some() {
            return Ok(());
        }
        let event = self
            .configuration_revision_native(
                tx,
                &change.owner,
                ResourceKind::Mapping,
                &previous.path,
                &previous.provider,
                change.applied_revision,
            )
            .await?;
        let (operation, action) = event.as_ref().map_or(("", "baseline"), |event| {
            (event.operation_id.as_str(), event.action.as_str())
        });
        self.save_mapping_version(
            tx,
            &change.owner,
            previous,
            change.applied_revision,
            operation,
            action,
        )
        .await
    }

    pub(super) async fn save_applied_mapping_version(
        &self,
        tx: &mut NativeTransaction,
        change: &MappingChange,
        action: &str,
    ) -> Result<()> {
        if change.desired.enabled || action == "delete" {
            self.save_mapping_version(
                tx,
                &change.owner,
                &change.desired,
                change.version.revision,
                &change.version.operation_id.to_string(),
                action,
            )
            .await?;
        }
        Ok(())
    }

    async fn save_mapping_version(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        mapping: &Mapping,
        revision: i64,
        operation: &str,
        action: &str,
    ) -> Result<()> {
        const INSERT: &str = "INSERT INTO mapping_config_versions \
            (owner,path,revision,operation_id,action,saved_at,mapping) VALUES(?,?,?,?,?,?,?)";
        let conflict = match self.backend {
            Backend::Mysql => " ON DUPLICATE KEY UPDATE revision=revision",
            _ => " ON CONFLICT(owner,path,revision) DO NOTHING",
        };
        let snapshot = if action == "delete" {
            "null".to_owned()
        } else {
            serde_json::to_string(mapping)?
        };
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                &*self.adapt_sql(&format!("{INSERT}{conflict}")),
            ))
            .bind(owner)
            .bind(&mapping.path)
            .bind(revision)
            .bind(operation)
            .bind(action)
            .bind(tunnel_pki::now())
            .bind(snapshot)
            .execute(connection)
            .await?;
        });
        Ok(())
    }
}

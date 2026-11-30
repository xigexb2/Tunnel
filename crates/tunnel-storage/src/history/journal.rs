//! 统计日志数据库身份与各采样源的提交水位。

use crate::{Backend, Database};
use anyhow::{Context, Result, ensure};
use sqlx::{Any, Transaction};
use uuid::Uuid;

pub(crate) const FLOW_JOURNAL_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS flow_journal_identity (slot BIGINT PRIMARY KEY, id VARCHAR(36) NOT NULL);
CREATE TABLE IF NOT EXISTS flow_journal_sources (id VARCHAR(36) PRIMARY KEY, last_batch VARCHAR(36) NOT NULL);
"#;

impl Database {
    pub async fn flow_journal_identity(&self) -> Result<Uuid> {
        let insert = match self.backend {
            Backend::Mysql => "INSERT IGNORE INTO flow_journal_identity(slot,id) VALUES(1,?)",
            _ => {
                "INSERT INTO flow_journal_identity(slot,id) VALUES(1,?) ON CONFLICT(slot) DO NOTHING"
            }
        };
        sqlx::query(&self.sql(insert))
            .bind(Uuid::new_v4().to_string())
            .execute(&mut *self.traffic_connection().await?)
            .await?;
        let value: String = sqlx::query_scalar("SELECT id FROM flow_journal_identity WHERE slot=1")
            .fetch_one(self.read_pool())
            .await?;
        value.parse().context("统计日志数据库身份无效")
    }

    pub async fn register_flow_journal(&self, source: Uuid) -> Result<()> {
        let insert = match self.backend {
            Backend::Mysql => "INSERT IGNORE INTO flow_journal_sources(id,last_batch) VALUES(?,'')",
            _ => {
                "INSERT INTO flow_journal_sources(id,last_batch) VALUES(?,'') ON CONFLICT(id) DO NOTHING"
            }
        };
        sqlx::query(&self.sql(insert))
            .bind(source.to_string())
            .execute(&mut *self.traffic_connection().await?)
            .await?;
        Ok(())
    }

    pub(super) async fn advance_flow_journal(
        &self,
        tx: &mut Transaction<'_, Any>,
        source: Uuid,
        batch: &str,
    ) -> Result<bool> {
        let source = source.to_string();
        let updated = sqlx::query(
            &self.sql("UPDATE flow_journal_sources SET last_batch=? WHERE id=? AND last_batch<>?"),
        )
        .bind(batch)
        .bind(&source)
        .bind(batch)
        .execute(&mut **tx)
        .await?;
        if updated.rows_affected() != 0 {
            return Ok(true);
        }
        let last: String =
            sqlx::query_scalar(&self.sql("SELECT last_batch FROM flow_journal_sources WHERE id=?"))
                .bind(&source)
                .fetch_one(&mut **tx)
                .await?;
        ensure!(last == batch, "统计日志确认水位与批次不一致");
        Ok(false)
    }
}

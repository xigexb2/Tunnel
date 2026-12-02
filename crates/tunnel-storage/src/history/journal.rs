//! 统计日志数据库身份与各采样源的提交水位。

use super::native_traffic_transaction;
use crate::{Backend, Database};
use anyhow::{Context, Result};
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
        let statement = self.sql(insert);
        let value: String = native_traffic_transaction!(self, tx, Driver, {
            sqlx::query::<Driver>(sqlx::AssertSqlSafe(&*statement))
                .bind(Uuid::new_v4().to_string())
                .execute(&mut **tx)
                .await?;
            let row = sqlx::query("SELECT id FROM flow_journal_identity WHERE slot=1")
                .fetch_one(&mut **tx)
                .await?;
            Ok(sqlx::Row::try_get_unchecked(&row, 0)?)
        })?;
        value.parse().context("统计日志数据库身份无效")
    }

    pub async fn register_flow_journal(&self, source: Uuid) -> Result<()> {
        let insert = match self.backend {
            Backend::Mysql => "INSERT IGNORE INTO flow_journal_sources(id,last_batch) VALUES(?,'')",
            _ => {
                "INSERT INTO flow_journal_sources(id,last_batch) VALUES(?,'') ON CONFLICT(id) DO NOTHING"
            }
        };
        let statement = self.sql(insert);
        native_traffic_transaction!(self, tx, Driver, {
            sqlx::query::<Driver>(sqlx::AssertSqlSafe(&*statement))
                .bind(source.to_string())
                .execute(&mut **tx)
                .await?;
            Ok(())
        })
    }
}

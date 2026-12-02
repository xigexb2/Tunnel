//! 协议目录的原生查询和事务，修改标签与审计同提交。

use super::{MySqlRepository, PostgresRepository, Repository, SqliteRepository};
use crate::{
    Database,
    protocol_catalog::{ProtocolId, ProtocolLabel},
    write_queue::Lane,
};
use anyhow::Result;
use sqlx::Row;
use std::collections::HashMap;
use uuid::Uuid;

const READ: &str = "SELECT protocol_id,label,enabled FROM protocol_catalog_labels";
const UPSERT: &str = "INSERT INTO protocol_catalog_labels(protocol_id,label,enabled) VALUES(?,?,?)
     ON CONFLICT(protocol_id) DO UPDATE SET label=excluded.label,enabled=excluded.enabled";
const MYSQL_UPSERT: &str =
    "INSERT INTO protocol_catalog_labels(protocol_id,label,enabled) VALUES(?,?,?)
     ON DUPLICATE KEY UPDATE label=VALUES(label),enabled=VALUES(enabled)";
const REMOVE: &str = "DELETE FROM protocol_catalog_labels WHERE protocol_id=?";
const AUDIT: &str = "INSERT INTO operation_audit
    (happened_at,id,category,owner,subject,source_addr,action,reason,generation,protocol_version)
    VALUES(?,?,'operation',?,?,'',?,?,'','')";

type LabelRow = (String, String, i64);

struct LabelChange<'a> {
    id: ProtocolId,
    label: Option<&'a ProtocolLabel>,
    owner: &'a str,
    now_ms: i64,
}

impl Database {
    pub async fn protocol_labels(&self) -> Result<HashMap<String, ProtocolLabel>> {
        let rows: Vec<LabelRow> = match &self.repository {
            Repository::Sqlite(repository) => {
                sqlx::query_as(READ).fetch_all(&repository.read).await?
            }
            Repository::Postgres(repository) => {
                sqlx::query_as(READ).fetch_all(&repository.pool).await?
            }
            Repository::Mysql(repository) => {
                sqlx::query(READ)
                    .fetch_all(&repository.pool)
                    .await?
                    .into_iter()
                    .map(|row| {
                        // utf8mb4_bin 的文本列仍按 UTF-8 校验和解码。
                        Ok((
                            row.try_get_unchecked(0)?,
                            row.try_get_unchecked(1)?,
                            row.try_get(2)?,
                        ))
                    })
                    .collect::<sqlx::Result<_>>()?
            }
        };
        Ok(rows
            .into_iter()
            .map(|(id, label, enabled)| {
                (
                    id,
                    ProtocolLabel {
                        label,
                        enabled: enabled != 0,
                    },
                )
            })
            .collect())
    }

    pub async fn save_protocol_label(
        &self,
        id: ProtocolId,
        label: &ProtocolLabel,
        owner: &str,
        now_ms: i64,
    ) -> Result<()> {
        self.change_protocol_label(LabelChange {
            id,
            label: Some(label),
            owner,
            now_ms,
        })
        .await
    }

    pub async fn reset_protocol_label(
        &self,
        id: ProtocolId,
        owner: &str,
        now_ms: i64,
    ) -> Result<()> {
        self.change_protocol_label(LabelChange {
            id,
            label: None,
            owner,
            now_ms,
        })
        .await
    }

    async fn change_protocol_label(&self, change: LabelChange<'_>) -> Result<()> {
        match &self.repository {
            Repository::Sqlite(repository) => repository.change(self, change).await,
            Repository::Postgres(repository) => repository.change(self, change).await,
            Repository::Mysql(repository) => repository.change(self, change).await,
        }
    }
}

// 事务及结果类型由具体 SQLx 驱动推断，业务语义和 SQL 参数顺序只定义一次。
macro_rules! change_label {
    ($connect:expr, $database:expr, $change:expr, $upsert:expr) => {{
        let change = $change;
        let admitted = $database.admit(Lane::Management, $connect).await?;
        // 提前返回时先将事务交给驱动回滚，再放行下一笔写入。
        let permit = admitted.1;
        let mut transaction = admitted.0;
        let audit = if let Some(label) = change.label {
            sqlx::query(sqlx::AssertSqlSafe($database.sql($upsert)))
                .bind(change.id.0)
                .bind(&label.label)
                .bind(i64::from(label.enabled))
                .execute(&mut *transaction)
                .await?;
            Some((
                "protocol_label_save",
                if label.enabled { "enabled" } else { "disabled" },
            ))
        } else {
            let deleted = sqlx::query(sqlx::AssertSqlSafe($database.sql(REMOVE)))
                .bind(change.id.0)
                .execute(&mut *transaction)
                .await?;
            (deleted.rows_affected() != 0).then_some(("protocol_label_reset", ""))
        };
        if let Some((action, reason)) = audit {
            sqlx::query(sqlx::AssertSqlSafe($database.sql(AUDIT)))
                .bind(change.now_ms)
                .bind(Uuid::new_v4().to_string())
                .bind(change.owner)
                .bind(change.id.0)
                .bind(action)
                .bind(reason)
                .execute(&mut *transaction)
                .await?;
        }
        transaction.commit().await?;
        drop(permit);
        Ok(())
    }};
}

impl SqliteRepository {
    async fn change(&self, database: &Database, change: LabelChange<'_>) -> Result<()> {
        change_label!(
            self.write.begin_with("BEGIN IMMEDIATE"),
            database,
            change,
            UPSERT
        )
    }
}

impl PostgresRepository {
    async fn change(&self, database: &Database, change: LabelChange<'_>) -> Result<()> {
        change_label!(self.pool.begin(), database, change, UPSERT)
    }
}

impl MySqlRepository {
    async fn change(&self, database: &Database, change: LabelChange<'_>) -> Result<()> {
        change_label!(self.pool.begin(), database, change, MYSQL_UPSERT)
    }
}

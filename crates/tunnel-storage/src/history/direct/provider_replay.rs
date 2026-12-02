//! 提供端重连后只能补报其参与、且仍在保留窗口内的直连。

use super::DirectTransfer;
use crate::{
    Backend, Database,
    repository::{NativeTransaction, native_transaction},
};
use anyhow::Result;
use sqlx::Row;
use uuid::Uuid;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS flow_direct_provider_replay (
    access_id VARCHAR(36) PRIMARY KEY, deadline BIGINT NOT NULL, session_limit BIGINT NOT NULL,
    sampled_at BIGINT NOT NULL, bytes_up BIGINT NOT NULL, bytes_down BIGINT NOT NULL,
    FOREIGN KEY(access_id) REFERENCES flow_direct_transfers(access_id) ON DELETE CASCADE
);
"#;

impl Database {
    pub(super) async fn open_provider_replay(
        &self,
        tx: &mut NativeTransaction,
        access_id: Uuid,
        deadline: i64,
        limit: i64,
    ) -> Result<()> {
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO flow_direct_provider_replay(access_id,deadline,session_limit,sampled_at,bytes_up,bytes_down) VALUES(?,?,?,0,0,0)",
            )))
            .bind(access_id.to_string())
            .bind(deadline)
            .bind(limit)
            .execute(connection)
            .await?;
        });
        Ok(())
    }

    pub async fn replay_direct_provider_audit(
        &self,
        provider: &str,
        access_id: Uuid,
        (sampled_at, now): (i64, i64),
        (up, down, final_sample): (i64, i64, bool),
    ) -> Result<bool> {
        let mut tx = self.begin_native_traffic_write().await?;
        let id = access_id.to_string();
        let query = match self.backend {
            Backend::Sqlite => {
                "SELECT t.owner,t.started_at,g.session_limit FROM flow_direct_transfers t JOIN flow_direct_provider_replay g ON t.access_id=g.access_id WHERE t.access_id=? AND t.device=? AND g.deadline>?"
            }
            _ => {
                "SELECT t.owner,t.started_at,g.session_limit FROM flow_direct_transfers t JOIN flow_direct_provider_replay g ON t.access_id=g.access_id WHERE t.access_id=? AND t.device=? AND g.deadline>? FOR UPDATE"
            }
        };
        let row: Option<(String, i64, i64)> = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(query)))
                .bind(&id)
                .bind(provider)
                .bind(now)
                .fetch_optional(connection)
                .await?
                .map(|row| -> sqlx::Result<_> {
                    Ok((row.try_get_unchecked(0)?, row.try_get(1)?, row.try_get(2)?))
                })
                .transpose()?
        });
        let Some((owner, started_at, limit)) = row else {
            return Ok(false);
        };
        let at = sampled_at.clamp(started_at, now.min(limit).max(started_at));
        if final_sample {
            self.record_provider_final(
                &mut tx,
                &DirectTransfer {
                    access_id,
                    owner: &owner,
                    provider,
                    started_at,
                },
                (up, down),
            )
            .await?;
        } else {
            // 中途样本只更新可观测水位，双端核对仍要求各自的末次样本。
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "UPDATE flow_direct_provider_replay SET sampled_at=?,bytes_up=?,bytes_down=? WHERE access_id=? AND sampled_at<=? AND bytes_up<=? AND bytes_down<=? AND NOT EXISTS (SELECT 1 FROM flow_direct_provider_audit WHERE access_id=?)",
                )))
                .bind(at)
                .bind(up)
                .bind(down)
                .bind(&id)
                .bind(at)
                .bind(up)
                .bind(down)
                .bind(&id)
                .execute(connection)
                .await?;
            });
        }
        tx.commit().await?;
        Ok(true)
    }
}

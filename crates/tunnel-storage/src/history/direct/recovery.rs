//! 原访问设备可通过正式控制连接补报直连累计样本。

use super::DirectTransfer;
use crate::{Database, repository::native_transaction};
use anyhow::Result;
use sqlx::Row;
use uuid::Uuid;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS flow_direct_report_grants (
    access_id VARCHAR(36) PRIMARY KEY, visitor VARCHAR(36) NOT NULL, deadline BIGINT NOT NULL,
    session_limit BIGINT NOT NULL,
    FOREIGN KEY(access_id) REFERENCES flow_direct_transfers(access_id) ON DELETE CASCADE
);
"#;

impl Database {
    pub async fn replay_direct_traffic(
        &self,
        visitor: &str,
        access_id: Uuid,
        sampled_at_ms: i64,
        now_ms: i64,
        (up, down, final_sample): (i64, i64, bool),
    ) -> Result<bool> {
        let mut tx = self.begin_native_traffic_write().await?;
        let query = self.sql(concat!(
            "SELECT t.owner,t.device,t.started_at,g.session_limit FROM flow_direct_transfers t JOIN flow_direct_report_grants g ",
            "ON t.access_id=g.access_id WHERE g.access_id=? AND g.visitor=? AND g.deadline>?"
        ));
        let row: Option<(String, String, i64, i64)> = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*query))
                .bind(access_id.to_string())
                .bind(visitor)
                .bind(now_ms)
                .fetch_optional(connection)
                .await?
                .map(|row| -> sqlx::Result<_> {
                    Ok((
                        row.try_get_unchecked(0)?,
                        row.try_get_unchecked(1)?,
                        row.try_get(2)?,
                        row.try_get(3)?,
                    ))
                })
                .transpose()?
        });
        let Some((owner, provider, started_at, limit)) = row else {
            return Ok(false);
        };
        let transfer = DirectTransfer {
            access_id,
            owner: &owner,
            provider: &provider,
            started_at,
        };
        // 允许设备时钟偏差，但只能补入原直连建立至该次会话的最长授权期限。
        let sampled_at = sampled_at_ms.clamp(started_at, now_ms.min(limit).max(started_at));
        self.record_direct_sample(&mut tx, &transfer, (sampled_at, up, down, final_sample))
            .await?;
        tx.commit().await?;
        Ok(true)
    }
}

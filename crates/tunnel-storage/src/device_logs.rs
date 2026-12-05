//! 每台设备保留固定数量的运行日志，批次提交与重放确认共用一个事务。

mod history;
pub use history::DeviceLogHistory;

use crate::{
    Backend, Database,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sqlx::Row;
use tunnel_protocol::device_logs::{MAX_BATCH, Record};
use uuid::Uuid;

pub const RETAINED_ROWS: i64 = 2000;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS device_log_heads (
    device VARCHAR(36) NOT NULL PRIMARY KEY,
    latest_cursor BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS device_log_rows (
    device VARCHAR(36) NOT NULL,
    log_cursor BIGINT NOT NULL,
    happened_at BIGINT NOT NULL,
    occurred_at BIGINT NOT NULL,
    event VARCHAR(40) NOT NULL,
    log_level VARCHAR(8) NOT NULL,
    dropped BIGINT NOT NULL,
    PRIMARY KEY(device,log_cursor)
);
CREATE TABLE IF NOT EXISTS device_log_batches (
    device VARCHAR(36) NOT NULL,
    batch_id VARCHAR(36) NOT NULL,
    end_cursor BIGINT NOT NULL,
    PRIMARY KEY(device,batch_id)
);
"#;

/// 客户端日志行，服务端接收时间为 Unix 毫秒，设备记录的发生时间为 Unix 秒
#[derive(Serialize)]
pub struct DeviceLog {
    pub cursor: i64,
    pub happened_at: i64,
    pub occurred_at: i64,
    pub event: String,
    pub level: String,
    pub dropped: i64,
}

/// 按客户端日志游标切分的结果，携带当前保留范围
#[derive(Serialize)]
pub struct DeviceLogsPage {
    pub items: Vec<DeviceLog>,
    pub oldest_cursor: i64,
    pub latest_cursor: i64,
    pub has_more: bool,
    pub retained_dropped: i64,
    pub pruned_since_after: String,
}

impl Database {
    /// 追加单台客户端的日志批次，以批次编号识别重传，在同一事务推进持久游标
    pub async fn append_device_logs(
        &self,
        device: &str,
        batch_id: Uuid,
        records: &[Record],
        dropped: u32,
        now: i64,
    ) -> Result<()> {
        ensure!(
            !batch_id.is_nil()
                && records.len() <= MAX_BATCH
                && (!records.is_empty() || dropped > 0)
                && records.iter().all(|record| record.occurred_at >= 0),
            "设备日志批次格式无效"
        );
        let mut tx = self.begin_native_traffic_write().await?;
        let lock = match self.backend {
            Backend::Mysql => {
                "INSERT INTO device_log_heads(device,latest_cursor) VALUES(?,0) \
                ON DUPLICATE KEY UPDATE latest_cursor=device_log_heads.latest_cursor"
            }
            _ => {
                "INSERT INTO device_log_heads(device,latest_cursor) VALUES(?,0) \
                ON CONFLICT(device) DO UPDATE SET latest_cursor=device_log_heads.latest_cursor"
            }
        };
        let batch_id = batch_id.to_string();
        let received = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(lock)))
                .bind(device)
                .execute(&mut *connection)
                .await?;
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(
                self.sql("SELECT end_cursor FROM device_log_batches WHERE device=? AND batch_id=?"),
            ))
            .bind(device)
            .bind(&batch_id)
            .fetch_optional(connection)
            .await?
        });
        if received.is_some() {
            tx.commit().await?;
            return Ok(());
        }
        let cursor = native_transaction!(&mut tx, connection, {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(
                self.sql("SELECT latest_cursor FROM device_log_heads WHERE device=?"),
            ))
            .bind(device)
            .fetch_one(connection)
            .await?
        });
        let mut rows = Vec::with_capacity(records.len() + 1);
        if dropped > 0 {
            rows.push((
                now / 1000,
                "log_records_dropped",
                "warn",
                i64::from(dropped),
            ));
        }
        rows.extend(records.iter().map(|record| {
            (
                record.occurred_at,
                record.event.code(),
                record.event.level(),
                0,
            )
        }));
        let end = cursor
            .checked_add(i64::try_from(rows.len())?)
            .ok_or_else(|| anyhow::anyhow!("设备日志游标耗尽"))?;
        let insert = self.sql("INSERT INTO device_log_rows \
            (device,log_cursor,happened_at,occurred_at,event,log_level,dropped) VALUES(?,?,?,?,?,?,?)");
        native_transaction!(&mut tx, connection, {
            for (cursor, (occurred_at, event, level, dropped)) in (cursor + 1..=end).zip(rows) {
                sqlx::query(sqlx::AssertSqlSafe(&*insert))
                    .bind(device)
                    .bind(cursor)
                    .bind(now)
                    .bind(occurred_at)
                    .bind(event)
                    .bind(level)
                    .bind(dropped)
                    .execute(&mut *connection)
                    .await?;
            }
        });
        self.finish_device_logs(&mut tx, device, &batch_id, end)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn finish_device_logs(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        batch_id: &str,
        end: i64,
    ) -> Result<()> {
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO device_log_batches(device,batch_id,end_cursor) VALUES(?,?,?)",
            )))
            .bind(device)
            .bind(batch_id)
            .bind(end)
            .execute(&mut *connection)
            .await?;
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("UPDATE device_log_heads SET latest_cursor=? WHERE device=?"),
            ))
            .bind(end)
            .bind(device)
            .execute(&mut *connection)
            .await?;
            if end > RETAINED_ROWS {
                let threshold = end - RETAINED_ROWS;
                for statement in [
                    "DELETE FROM device_log_rows WHERE device=? AND log_cursor<=?",
                    "DELETE FROM device_log_batches WHERE device=? AND end_cursor<=?",
                ] {
                    sqlx::query(sqlx::AssertSqlSafe(self.sql(statement)))
                        .bind(device)
                        .bind(threshold)
                        .execute(&mut *connection)
                        .await?;
                }
            }
            Ok(())
        })
    }

    /// 按游标及上限读取单台设备日志，页游标反映当前保留范围
    pub async fn device_logs_page(
        &self,
        device: &str,
        after: Option<i64>,
        before: Option<i64>,
        limit: i64,
    ) -> Result<DeviceLogsPage> {
        let (comparison, order, boundary) = match (after, before) {
            (Some(cursor), _) => (">", "ASC", cursor),
            (None, Some(cursor)) => ("<", "DESC", cursor),
            (None, None) => ("<=", "DESC", i64::MAX),
        };
        let sum_type = match self.backend {
            Backend::Mysql => "SIGNED",
            _ => "BIGINT",
        };
        // 在同一查询快照中读取保留窗口与分页，避免并发裁剪后错报缺口。
        let statement = format!(
            "WITH retained AS (
                SELECT COALESCE(MIN(log_cursor), 0) AS oldest_cursor,
                     CAST(COALESCE(SUM(dropped), 0) AS {sum_type}) AS retained_dropped
                FROM device_log_rows WHERE device=?
             ), window_page AS (
                SELECT log_cursor,happened_at,occurred_at,event,log_level,dropped
                FROM device_log_rows WHERE device=? AND log_cursor{comparison}?
                ORDER BY log_cursor {order} LIMIT ?
             )
             SELECT r.oldest_cursor,r.retained_dropped,COALESCE(h.latest_cursor, 0) AS latest_cursor,p.*
             FROM retained r LEFT JOIN device_log_heads h ON h.device=?
             LEFT JOIN window_page p ON 1=1 ORDER BY p.log_cursor {order}"
        );
        let query = self.adapt_sql(&statement);
        let (oldest_cursor, latest_cursor, retained_dropped, mut items) =
            native_read!(self, pool, {
                let rows = sqlx::query(sqlx::AssertSqlSafe(&*query))
                    .bind(device)
                    .bind(device)
                    .bind(boundary)
                    .bind(limit + 1)
                    .bind(device)
                    .fetch_all(pool)
                    .await?;
                let window = rows.first().context("设备日志查询未返回保留窗口")?;
                let oldest_cursor: i64 = window.try_get("oldest_cursor")?;
                let latest_cursor: i64 = window.try_get("latest_cursor")?;
                let retained_dropped = window.try_get("retained_dropped")?;
                let mut items = Vec::with_capacity(rows.len());
                for row in &rows {
                    if let Some(cursor) = row.try_get::<Option<i64>, _>("log_cursor")? {
                        items.push(DeviceLog {
                            cursor,
                            happened_at: row.try_get("happened_at")?,
                            occurred_at: row.try_get("occurred_at")?,
                            event: row.try_get_unchecked("event")?,
                            level: row.try_get_unchecked("log_level")?,
                            dropped: row.try_get("dropped")?,
                        });
                    }
                }
                (oldest_cursor, latest_cursor, retained_dropped, items)
            });
        let pruned_since_after = after.map_or(0, |cursor| {
            let expired_through = if oldest_cursor > 0 {
                oldest_cursor - 1
            } else {
                latest_cursor
            };
            expired_through.saturating_sub(cursor).max(0)
        });
        let has_more = items.len() > limit as usize;
        items.truncate(limit as usize);
        Ok(DeviceLogsPage {
            items,
            oldest_cursor,
            latest_cursor,
            has_more,
            retained_dropped,
            pruned_since_after: pruned_since_after.to_string(),
        })
    }
}

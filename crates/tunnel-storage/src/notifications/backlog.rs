//! 展示当前账号的待投递队列，不读入通知正文和渠道凭据。

use super::native_rows;
use super::{Database, MAX_OWNER_DELIVERIES};
use crate::repository::native_read;
use anyhow::Result;
use serde::Serialize;

#[derive(Serialize)]
pub struct NotificationBacklog {
    pub queued: i64,
    pub sending: i64,
    pub retry_wait: i64,
    pub oldest_active_at: Option<i64>,
    pub owner_limit: i64,
}

struct DeliveryState {
    status: String,
    items: i64,
    oldest_at: i64,
}

native_rows!(DeliveryState {
    status: text,
    items: integer,
    oldest_at: integer
});

impl Database {
    pub async fn notification_backlog(&self, owner: &str) -> Result<NotificationBacklog> {
        let rows: Vec<DeliveryState> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
            "SELECT status,COUNT(*) AS items,MIN(created_at) AS oldest_at FROM notification_deliveries
             WHERE owner=? AND status IN ('queued','sending','retry_wait') GROUP BY status",
        )))
        .bind(owner)
        .fetch_all(pool)
        .await?
        });
        let mut backlog = NotificationBacklog {
            queued: 0,
            sending: 0,
            retry_wait: 0,
            oldest_active_at: None,
            owner_limit: MAX_OWNER_DELIVERIES,
        };
        for row in rows {
            match row.status.as_str() {
                "queued" => backlog.queued = row.items,
                "sending" => backlog.sending = row.items,
                "retry_wait" => backlog.retry_wait = row.items,
                _ => continue,
            }
            backlog.oldest_active_at = Some(
                backlog
                    .oldest_active_at
                    .map_or(row.oldest_at, |at| at.min(row.oldest_at)),
            );
        }
        Ok(backlog)
    }
}

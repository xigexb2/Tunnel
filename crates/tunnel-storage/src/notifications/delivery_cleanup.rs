//! 回收过期租约并按保留期清除已结束的投递与告警。

use super::{
    native::{query_for, text},
    *,
};

const TERMINAL: &str = "('failed','succeeded','uncertain','suppressed','cancelled')";

impl Database {
    pub(super) async fn expire_notification_attempts(
        &self,
        tx: &mut NativeTransaction,
        now: i64,
    ) -> Result<()> {
        // 邮件可能已提交 DATA，超时后保留未知状态，由操作员核对后决定是否重发。
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
            "UPDATE notification_deliveries SET status='uncertain',finished_at=?,result_code='lease_expired',attempt_id=NULL,lease_until=NULL
             WHERE status='sending' AND lease_until<=? AND COALESCE(result_code,'')<>'dispatch_pending'
               AND (expires_at<=? OR attempts>=max_attempts
               OR EXISTS (SELECT 1 FROM notification_channels c WHERE c.id=notification_deliveries.channel_id AND c.owner=notification_deliveries.owner AND c.kind IN ('email','smtp')))",
        )))
            .bind(now).bind(now).bind(now).execute(connection).await?;
        });
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
            "UPDATE notification_deliveries SET status='failed',finished_at=?,result_code='delivery_expired',attempt_id=NULL,lease_until=NULL
             WHERE expires_at<=? AND (status IN ('queued','retry_wait')
               OR (status='sending' AND result_code='dispatch_pending' AND lease_until<=?))",
        )))
            .bind(now).bind(now).bind(now).execute(connection).await?;
        });
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
            "UPDATE notification_deliveries SET status='cancelled',finished_at=?,result_code='channel_deleted',attempt_id=NULL,lease_until=NULL
             WHERE status IN ('queued','retry_wait','sending') AND next_at<=?
               AND NOT EXISTS (SELECT 1 FROM notification_channels c WHERE c.id=notification_deliveries.channel_id AND c.owner=notification_deliveries.owner)",
        )))
        .bind(now).bind(now).execute(connection).await?;
        });
        Ok(())
    }

    pub async fn prune_notifications(&self, now: i64) -> Result<u64> {
        let mut tx = self.lock_native_notifications().await?;
        let until = now.saturating_sub(RETENTION_SECS);
        // 旧版恢复取消的投递没有完成时间，从原投递过期时间起计算保留期。
        let statement = format!(
            "SELECT id FROM notification_deliveries WHERE status IN {TERMINAL}
             AND (finished_at<? OR (finished_at IS NULL AND status='cancelled'
                  AND result_code='secure_recovery' AND expires_at<?))
             ORDER BY COALESCE(finished_at,expires_at),id LIMIT 128"
        );
        let mut removed = prune_ids(
            self,
            &mut tx,
            &statement,
            "DELETE FROM notification_deliveries WHERE id=?",
            &[until, until],
        )
        .await?;
        removed += prune_ids(self, &mut tx, "SELECT id FROM notification_audit WHERE happened_at<? ORDER BY happened_at,id LIMIT 128", "DELETE FROM notification_audit WHERE id=?", &[until]).await?;
        removed += prune_ids(self, &mut tx, "SELECT id FROM notification_alerts WHERE (status='resolved' OR NOT EXISTS (SELECT 1 FROM notification_rules r WHERE r.id=notification_alerts.rule_id)) AND changed_at<? ORDER BY changed_at,id LIMIT 128", "DELETE FROM notification_alerts WHERE id=?", &[until]).await?;
        removed += prune_ids(
            self,
            &mut tx,
            "SELECT id FROM notification_alert_events WHERE occurred_at<? ORDER BY occurred_at,id LIMIT 128",
            "DELETE FROM notification_alert_events WHERE id=?",
            &[until],
        )
        .await?;
        tx.commit().await?;
        Ok(removed)
    }
}

async fn prune_ids(
    db: &Database,
    tx: &mut NativeTransaction,
    select: &str,
    delete: &'static str,
    limits: &[i64],
) -> Result<u64> {
    let select = db.adapt_sql(select);
    let ids: Vec<String> = native_transaction!(tx, connection, {
        let mut query = query_for(&mut *connection, &select);
        for &limit in limits {
            query = query.bind(limit);
        }
        query
            .try_map(|row| text(&row, "id"))
            .fetch_all(connection)
            .await?
    });
    let mut removed = 0;
    for id in ids {
        removed += native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(db.sql(delete)))
                .bind(id)
                .execute(connection)
                .await?
                .rows_affected()
        });
    }
    Ok(removed)
}

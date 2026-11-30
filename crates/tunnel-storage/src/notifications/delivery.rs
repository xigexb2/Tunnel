//! 投递领取、租约围栏与有限历史清理

use super::{catalog::optional_policy, *};
use sqlx::Row;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const TERMINAL: &str = "('failed','succeeded','uncertain','suppressed','cancelled')";
const GLOBAL_SEND_INTERVAL_MS: i64 = 250;

fn sendable_in_window(row: Option<&sqlx::any::AnyRow>, now: i64) -> Result<bool> {
    match row {
        Some(row) => Ok(!optional_policy(row, "policy_config")?.in_quiet_hours(now)),
        None => Ok(false),
    }
}

impl Database {
    pub async fn notification_deliveries(
        &self,
        owner: &str,
        channel_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<NotificationDelivery>> {
        let channel = channel_id.unwrap_or("");
        Ok(sqlx::query_as(&self.sql("SELECT * FROM notification_deliveries WHERE owner=? AND (?='' OR channel_id=?) ORDER BY created_at DESC,id DESC LIMIT ?"))
            .bind(owner).bind(channel).bind(channel).bind(limit.clamp(1,500))
            .fetch_all(self.read_pool()).await?)
    }

    pub async fn claim_notification(&self, lease_secs: i64) -> Result<Option<ClaimedDelivery>> {
        // 空队列轮询无需与配置、统计争用数据库写入窗口。
        let due: Option<String> = sqlx::query_scalar(&self.sql(
            "SELECT id FROM notification_deliveries
             WHERE status IN ('queued','retry_wait','sending') AND next_at<=? LIMIT 1",
        ))
        .bind(tunnel_pki::now())
        .fetch_optional(self.read_pool())
        .await?;
        if due.is_none() {
            return Ok(None);
        }
        let mut tx = self.lock_notifications().await?;
        let now_ms = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        let now = now_ms.div_euclid(1000);
        let next_send: i64 = sqlx::query_scalar("SELECT epoch FROM notification_gate WHERE id=2")
            .fetch_one(&mut **tx)
            .await?;
        if next_send > now_ms {
            tx.commit().await?;
            return Ok(None);
        }
        self.expire_notification_attempts(&mut tx, now).await?;
        let row = sqlx::query(&self.sql(
            "SELECT d.* FROM notification_deliveries d JOIN notification_channels c ON c.id=d.channel_id AND c.owner=d.owner
             WHERE d.status IN ('queued','retry_wait','sending') AND d.attempts<d.max_attempts AND d.next_at<=?
               AND c.next_send_at<=?
               AND NOT EXISTS (SELECT 1 FROM notification_deliveries running
                 WHERE running.channel_id=d.channel_id AND running.status='sending' AND running.next_at>?)
             ORDER BY d.next_at,d.id LIMIT 1",
        ))
        .bind(now).bind(now).bind(now).fetch_optional(&mut **tx).await?;
        let Some(row) = row else {
            tx.commit().await?;
            return Ok(None);
        };
        let mut delivery = NotificationDelivery::from_row(&row)?;
        let channel_revision: i64 = row.try_get("channel_revision")?;
        let channel: NotificationChannel =
            sqlx::query_as(&self.sql("SELECT * FROM notification_channels WHERE owner=? AND id=?"))
                .bind(&delivery.owner)
                .bind(&delivery.channel_id)
                .fetch_one(&mut **tx)
                .await?;
        if channel.enabled != 1
            || channel.revision != channel_revision
            || !self
                .alert_allows_delivery(&mut tx, &delivery, row.try_get("alert_revision")?, now)
                .await?
        {
            self.suppress_notification(&mut tx, &delivery, now).await?;
            tx.commit().await?;
            return Ok(None);
        }
        let message = serde_json::from_str(&crate::row::utf8(&row, "message")?)?;
        let smtp = sqlx::query_as(
            &self
                .sql("SELECT accepted,refused FROM notification_smtp_progress WHERE delivery_id=?"),
        )
        .bind(&delivery.id)
        .fetch_optional(&mut **tx)
        .await?
        .unwrap_or_default();
        let attempt_id = Uuid::new_v4().to_string();
        let lease_until = now
            .saturating_add(lease_secs.clamp(5, 90))
            .min(delivery.expires_at);
        sqlx::query(&self.sql("UPDATE notification_deliveries SET status='sending',attempt_id=?,lease_until=?,next_at=?,result_code='dispatch_pending' WHERE id=?"))
            .bind(&attempt_id).bind(lease_until).bind(lease_until).bind(&delivery.id)
            .execute(&mut **tx).await?;
        sqlx::query(&self.sql("UPDATE notification_channels SET next_send_at=? WHERE id=?"))
            .bind(now.saturating_add(2))
            .bind(&channel.id)
            .execute(&mut **tx)
            .await?;
        sqlx::query(&self.sql("UPDATE notification_gate SET epoch=? WHERE id=2"))
            .bind(now_ms.saturating_add(GLOBAL_SEND_INTERVAL_MS))
            .execute(&mut **tx)
            .await?;
        tx.commit().await?;
        delivery.status = "sending".into();
        delivery.next_at = lease_until;
        Ok(Some(ClaimedDelivery {
            delivery,
            attempt_id,
            channel,
            message,
            smtp,
        }))
    }

    /// 临发前比对租约和配置，并持久记录发送已开始。
    pub async fn begin_notification_send(&self, lease: &ClaimedDelivery) -> Result<bool> {
        let mut tx = self.lock_notifications().await?;
        let now = tunnel_pki::now();
        let valid = sqlx::query(&self.sql(
            "SELECT p.config AS policy_config FROM notification_deliveries d
             JOIN notification_channels c ON c.id=d.channel_id AND c.owner=d.owner
             LEFT JOIN notification_alerts a ON a.id=d.alert_id AND a.owner=d.owner
             LEFT JOIN notification_rules r ON r.id=a.rule_id AND r.owner=d.owner
             LEFT JOIN notification_rule_policies p ON p.rule_id=r.id
             JOIN accounts account ON account.username=d.owner
             LEFT JOIN account_access_state access ON access.owner=d.owner
             WHERE d.id=? AND d.attempt_id=? AND d.status='sending' AND d.lease_until>?
               AND d.result_code='dispatch_pending' AND d.attempts<d.max_attempts
               AND c.enabled=1 AND c.revision=d.channel_revision
               AND account.must_change=0 AND COALESCE(access.enabled,1)=1
               AND (account.role='admin' OR (?=0 AND account.role IN ('maintainer','operator')))
               AND (d.alert_id IS NULL OR (a.revision=d.alert_revision AND r.revision=a.rule_revision AND r.enabled=1 AND r.mute_until<=?))",
        ))
        .bind(&lease.delivery.id).bind(&lease.attempt_id).bind(now)
        .bind(i64::from(RulePolicy::is_admin_event(&lease.delivery.event_type))).bind(now)
        .fetch_optional(&mut **tx).await?;
        let sendable = sendable_in_window(valid.as_ref(), now)?;
        if sendable {
            // 清除待发送标识后，重领取的 SMTP 才需要按外部结果未知处理。
            sqlx::query(&self.sql("UPDATE notification_deliveries SET attempts=attempts+1,result_code=NULL WHERE id=? AND attempt_id=?"))
                .bind(&lease.delivery.id)
                .bind(&lease.attempt_id)
                .execute(&mut **tx)
                .await?;
        }
        tx.commit().await?;
        Ok(sendable)
    }

    pub async fn finish_notification(
        &self,
        lease: &ClaimedDelivery,
        outcome: DeliveryOutcome,
        finished_at: i64,
        elapsed_ms: i64,
        smtp: Option<SmtpProgress>,
    ) -> Result<bool> {
        let (mut status, mut next_at, mut result_code) = match outcome {
            DeliveryOutcome::Succeeded => ("succeeded", finished_at, None),
            DeliveryOutcome::Failed { code } => ("failed", finished_at, Some(code)),
            DeliveryOutcome::Uncertain { code } => ("uncertain", finished_at, Some(code)),
            DeliveryOutcome::Suppressed { code } => ("suppressed", finished_at, Some(code)),
            DeliveryOutcome::Retry { at, code } => {
                let next_at = at.max(finished_at.saturating_add(1));
                if next_at < lease.delivery.expires_at
                    && lease.delivery.attempts < lease.delivery.max_attempts
                {
                    ("retry_wait", next_at, Some(code))
                } else {
                    ("failed", finished_at, Some(code))
                }
            }
        };
        // 与过期扫描按同一顺序获取写锁，避免行锁和状态索引范围锁互相等待。
        let mut tx = self.lock_notifications().await?;
        if status == "retry_wait"
            && let Some(alert_id) = &lease.delivery.alert_id
        {
            let current: Option<i64> = sqlx::query_scalar(&self.sql(
                "SELECT a.revision FROM notification_alerts a JOIN notification_deliveries d
                 ON d.alert_id=a.id AND d.alert_revision=a.revision AND d.owner=a.owner
                 WHERE a.id=? AND d.id=?",
            ))
            .bind(alert_id)
            .bind(&lease.delivery.id)
            .fetch_optional(&mut **tx)
            .await?;
            if current.is_none() {
                status = "suppressed";
                next_at = finished_at;
                result_code = Some("alert_superseded");
            }
        }
        let result_code = result_code.map(|code| {
            if valid_code(code, 64) {
                code
            } else {
                "adapter_result"
            }
        });
        let final_at = (status != "retry_wait").then_some(finished_at);
        let updated = sqlx::query(&self.sql(
            "UPDATE notification_deliveries SET status=?,next_at=?,finished_at=?,elapsed_ms=?,result_code=?,attempt_id=NULL,lease_until=NULL
             WHERE id=? AND attempt_id=? AND status='sending' AND lease_until>?",
        ))
        .bind(status).bind(next_at).bind(final_at).bind(elapsed_ms.max(0)).bind(result_code)
        .bind(&lease.delivery.id).bind(&lease.attempt_id).bind(finished_at)
        .execute(&mut **tx).await?;
        let changed = updated.rows_affected() == 1;
        if changed
            && status == "suppressed"
            && let Some(alert_id) = &lease.delivery.alert_id
        {
            self.count_suppressed_notifications(&mut tx, alert_id, 1)
                .await?;
        }
        if let Some(smtp) = smtp.filter(|_| changed) {
            let statement = match self.backend {
                Backend::Mysql => {
                    "INSERT INTO notification_smtp_progress(delivery_id,accepted,refused) VALUES(?,?,?) ON DUPLICATE KEY UPDATE accepted=VALUES(accepted),refused=VALUES(refused)"
                }
                _ => {
                    "INSERT INTO notification_smtp_progress(delivery_id,accepted,refused) VALUES(?,?,?) ON CONFLICT(delivery_id) DO UPDATE SET accepted=excluded.accepted,refused=excluded.refused"
                }
            };
            sqlx::query(&self.sql(statement))
                .bind(&lease.delivery.id)
                .bind(smtp.accepted)
                .bind(smtp.refused)
                .execute(&mut **tx)
                .await?;
        }
        tx.commit().await?;
        Ok(changed)
    }

    pub(super) async fn alert_allows_delivery(
        &self,
        tx: &mut Transaction<'_, Any>,
        delivery: &NotificationDelivery,
        revision: Option<i64>,
        now: i64,
    ) -> Result<bool> {
        let Some(id) = &delivery.alert_id else {
            return Ok(true);
        };
        let valid = sqlx::query(&self.sql(
            "SELECT p.config AS policy_config FROM notification_alerts a JOIN notification_rules r ON r.id=a.rule_id AND r.owner=a.owner
             LEFT JOIN notification_rule_policies p ON p.rule_id=r.id
             JOIN accounts account ON account.username=a.owner
             LEFT JOIN account_access_state access ON access.owner=a.owner
             WHERE a.id=? AND a.owner=? AND a.revision=? AND a.rule_revision=r.revision AND r.enabled=1 AND r.mute_until<=?
                AND account.must_change=0 AND COALESCE(access.enabled,1)=1
                AND (account.role='admin' OR (?=0 AND account.role IN ('maintainer','operator')))",
        ))
        .bind(id).bind(&delivery.owner).bind(revision).bind(now)
        .bind(i64::from(RulePolicy::is_admin_event(&delivery.event_type)))
        .fetch_optional(&mut **tx).await?;
        sendable_in_window(valid.as_ref(), now)
    }

    async fn suppress_notification(
        &self,
        tx: &mut Transaction<'_, Any>,
        delivery: &NotificationDelivery,
        at: i64,
    ) -> Result<()> {
        sqlx::query(&self.sql("UPDATE notification_deliveries SET status='suppressed',finished_at=?,result_code='stale_configuration',attempt_id=NULL,lease_until=NULL WHERE id=?"))
            .bind(at).bind(&delivery.id).execute(&mut **tx).await?;
        if let Some(alert_id) = &delivery.alert_id {
            self.count_suppressed_notifications(tx, alert_id, 1).await?;
        }
        Ok(())
    }

    async fn expire_notification_attempts(
        &self,
        tx: &mut Transaction<'_, Any>,
        now: i64,
    ) -> Result<()> {
        // 邮件可能已提交 DATA，超时后保留未知状态，由操作员核对后决定是否重发。
        sqlx::query(&self.sql(
            "UPDATE notification_deliveries SET status='uncertain',finished_at=?,result_code='lease_expired',attempt_id=NULL,lease_until=NULL
             WHERE status='sending' AND lease_until<=? AND COALESCE(result_code,'')<>'dispatch_pending'
               AND (expires_at<=? OR attempts>=max_attempts
               OR EXISTS (SELECT 1 FROM notification_channels c WHERE c.id=notification_deliveries.channel_id AND c.owner=notification_deliveries.owner AND c.kind IN ('email','smtp')))",
        ))
            .bind(now).bind(now).bind(now).execute(&mut **tx).await?;
        sqlx::query(&self.sql(
            "UPDATE notification_deliveries SET status='failed',finished_at=?,result_code='delivery_expired',attempt_id=NULL,lease_until=NULL
             WHERE expires_at<=? AND (status IN ('queued','retry_wait')
               OR (status='sending' AND result_code='dispatch_pending' AND lease_until<=?))",
        ))
            .bind(now).bind(now).bind(now).execute(&mut **tx).await?;
        sqlx::query(&self.sql(
            "UPDATE notification_deliveries SET status='cancelled',finished_at=?,result_code='channel_deleted',attempt_id=NULL,lease_until=NULL
             WHERE status IN ('queued','retry_wait','sending') AND next_at<=?
               AND NOT EXISTS (SELECT 1 FROM notification_channels c WHERE c.id=notification_deliveries.channel_id AND c.owner=notification_deliveries.owner)",
        ))
        .bind(now).bind(now).execute(&mut **tx).await?;
        Ok(())
    }

    pub async fn prune_notifications(&self, now: i64) -> Result<u64> {
        let mut tx = self.lock_notifications().await?;
        let until = now.saturating_sub(RETENTION_SECS);
        let statement = format!(
            "SELECT id FROM notification_deliveries WHERE status IN {TERMINAL} AND finished_at<? ORDER BY finished_at,id LIMIT 128"
        );
        let mut removed = prune_ids(
            self,
            &mut tx,
            &statement,
            "DELETE FROM notification_deliveries WHERE id=?",
            until,
        )
        .await?;
        removed += prune_ids(self, &mut tx, "SELECT id FROM notification_audit WHERE happened_at<? ORDER BY happened_at,id LIMIT 128", "DELETE FROM notification_audit WHERE id=?", until).await?;
        removed += prune_ids(self, &mut tx, "SELECT id FROM notification_alerts WHERE (status='resolved' OR NOT EXISTS (SELECT 1 FROM notification_rules r WHERE r.id=notification_alerts.rule_id)) AND changed_at<? ORDER BY changed_at,id LIMIT 128", "DELETE FROM notification_alerts WHERE id=?", until).await?;
        tx.commit().await?;
        Ok(removed)
    }
}

async fn prune_ids(
    db: &Database,
    tx: &mut Transaction<'_, Any>,
    select: &str,
    delete: &'static str,
    until: i64,
) -> Result<u64> {
    let ids: Vec<String> = sqlx::query_scalar(&db.adapt_sql(select))
        .bind(until)
        .fetch_all(&mut **tx)
        .await?;
    let mut removed = 0;
    for id in ids {
        removed += sqlx::query(&db.sql(delete))
            .bind(id)
            .execute(&mut **tx)
            .await?
            .rows_affected();
    }
    Ok(removed)
}

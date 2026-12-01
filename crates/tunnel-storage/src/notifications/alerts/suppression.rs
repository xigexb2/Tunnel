//! 合并尚未发送的短暂告警，并在事务内限制重复事件入队。

use super::{AlertEvent, *};

impl Database {
    pub(in crate::notifications) async fn count_suppressed_notifications(
        &self,
        tx: &mut Transaction<'_, Any>,
        alert_id: &str,
        count: i64,
    ) -> Result<()> {
        if count != 0 {
            sqlx::query(
                &self.sql("UPDATE notification_alerts SET suppressed=suppressed+? WHERE id=?"),
            )
            .bind(count)
            .bind(alert_id)
            .execute(&mut **tx)
            .await?;
        }
        Ok(())
    }

    pub(super) async fn suppress_superseded_deliveries(
        &self,
        tx: &mut Transaction<'_, Any>,
        alert_id: &str,
        revision: i64,
        at: i64,
    ) -> Result<()> {
        // 保留正在发送的租约，由发送前校验和迟到结果围栏处理。
        let updated = sqlx::query(&self.sql(
            "UPDATE notification_deliveries SET status='suppressed',finished_at=?,result_code='alert_superseded'
             WHERE alert_id=? AND alert_revision<? AND status IN ('queued','retry_wait')",
        ))
        .bind(at)
        .bind(alert_id)
        .bind(revision)
        .execute(&mut **tx)
        .await?;
        self.count_suppressed_notifications(tx, alert_id, i64::try_from(updated.rows_affected())?)
            .await
    }

    pub(super) async fn alert_suppression(
        &self,
        tx: &mut Transaction<'_, Any>,
        event: &AlertEvent<'_>,
        channel: &NotificationChannel,
    ) -> Result<Option<&'static str>> {
        let policy = &event.rule.policy;
        if event.source == "recovery" && policy.skip_unsent_recovery {
            // 快速复发可能压掉已入队的恢复通知。只要当前收件渠道仍有未闭环的故障，就保留恢复。
            let outstanding: Option<i64> = sqlx::query_scalar(&self.sql(
                "SELECT CASE WHEN source='fault' THEN 1 ELSE 0 END FROM notification_deliveries
                 WHERE alert_id=? AND alert_revision<? AND channel_id=? AND owner=?
                   AND event_type=? AND channel_revision=? AND attempts>0
                   AND (source='fault' OR (source='recovery' AND status='succeeded'))
                 ORDER BY alert_revision DESC LIMIT 1",
            ))
            .bind(event.id)
            .bind(event.revision)
            .bind(&channel.id)
            .bind(&channel.owner)
            .bind(&event.observation.event_type)
            .bind(channel.revision)
            .fetch_optional(&mut **tx)
            .await?;
            if outstanding != Some(1) {
                return Ok(Some("short_incident"));
            }
        }
        // 频控合并重复故障，已经尝试发送的故障仍占用冷却时间。
        if policy.cooldown_secs == 0 || event.source != "fault" {
            return Ok(None);
        }
        let by_resource = matches!(policy.group_by, AlertGroup::Resource);
        let since = event
            .observation
            .at
            .saturating_sub(i64::from(policy.cooldown_secs));
        let recent: Option<String> = sqlx::query_scalar(&self.sql(
            "SELECT d.id FROM notification_deliveries d JOIN notification_alerts a ON a.id=d.alert_id AND a.owner=d.owner
             WHERE d.owner=? AND d.channel_id=? AND d.channel_revision=? AND d.source='fault'
               AND (d.attempts>0 OR d.status NOT IN ('suppressed','cancelled'))
               AND d.created_at>? AND a.rule_id=? AND a.rule_revision=? AND (?=0 OR d.alert_id=?) LIMIT 1",
        ))
        .bind(&channel.owner)
        .bind(&channel.id)
        .bind(channel.revision)
        .bind(since)
        .bind(&event.rule.id)
        .bind(event.rule.revision)
        .bind(i64::from(by_resource))
        .bind(event.id)
        .fetch_optional(&mut **tx)
        .await?;
        Ok(recent.map(|_| "rule_cooldown"))
    }
}

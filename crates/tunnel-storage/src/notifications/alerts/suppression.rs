//! 合并尚未发送的短暂告警，并在事务内限制重复事件入队。

use super::{AlertEvent, *};

impl Database {
    pub(super) async fn alert_suppression(
        &self,
        tx: &mut Transaction<'_, Any>,
        event: &AlertEvent<'_>,
        channel: &NotificationChannel,
    ) -> Result<Option<&'static str>> {
        let policy = &event.rule.policy;
        if event.source == "recovery" && policy.skip_unsent_recovery {
            let attempted: Option<String> = sqlx::query_scalar(&self.sql(
                "SELECT id FROM notification_deliveries
                 WHERE alert_id=? AND alert_revision=? AND channel_id=? AND owner=?
                   AND source='fault' AND attempts>0 LIMIT 1",
            ))
            .bind(event.id)
            .bind(event.revision.saturating_sub(1))
            .bind(&channel.id)
            .bind(&channel.owner)
            .fetch_optional(&mut **tx)
            .await?;
            if attempted.is_none() {
                return Ok(Some("short_incident"));
            }
        }
        // 频控合并重复故障，使已收到故障的渠道仍能及时获知恢复。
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
             WHERE d.owner=? AND d.channel_id=? AND d.source='fault' AND d.status NOT IN ('suppressed','cancelled')
               AND d.created_at>? AND a.rule_id=? AND a.rule_revision=? AND (?=0 OR d.alert_id=?) LIMIT 1",
        ))
        .bind(&channel.owner)
        .bind(&channel.id)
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

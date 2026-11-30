//! 投递入队与配额在同一事务内完成

use super::*;
use sqlx::Row;
use uuid::Uuid;

pub(super) struct QueueRequest<'a> {
    pub channel: &'a NotificationChannel,
    pub alert: Option<(&'a str, i64)>,
    pub source: &'a str,
    pub parent_id: Option<&'a str>,
    pub message: &'a NotificationMessage,
    pub at: i64,
    pub skip_reason: Option<&'a str>,
}

impl Database {
    pub async fn queue_notification_test(
        &self,
        owner: &str,
        channel_id: &str,
        message: &NotificationMessage,
        now: i64,
    ) -> Result<String> {
        message.validate()?;
        let mut tx = self.lock_notifications().await?;
        let channel = self
            .notification_channel_tx(&mut tx, owner, channel_id)
            .await?;
        ensure!(channel.enabled == 1, NotificationStoreError::Conflict);
        let admitted = sqlx::query(&self.sql("UPDATE notification_channels SET next_test_at=? WHERE owner=? AND id=? AND next_test_at<=?"))
            .bind(now.saturating_add(10)).bind(owner).bind(channel_id).bind(now)
            .execute(&mut **tx).await?;
        ensure!(
            admitted.rows_affected() == 1,
            NotificationStoreError::RateLimited
        );
        let id = self
            .queue_notification(
                &mut tx,
                &QueueRequest {
                    channel: &channel,
                    alert: None,
                    source: "test",
                    parent_id: None,
                    message,
                    at: now,
                    skip_reason: None,
                },
            )
            .await?;
        self.notification_audit(&mut tx, owner, "delivery_test", &id, now)
            .await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn retry_notification(
        &self,
        owner: &str,
        delivery_id: &str,
        now: i64,
    ) -> Result<String> {
        let mut tx = self.lock_notifications().await?;
        let original =
            sqlx::query(&self.sql("SELECT * FROM notification_deliveries WHERE owner=? AND id=?"))
                .bind(owner)
                .bind(delivery_id)
                .fetch_optional(&mut **tx)
                .await?;
        let original = original.ok_or(NotificationStoreError::NotFound)?;
        let old = NotificationDelivery::from_row(&original)?;
        let original_channel_revision: i64 = original.try_get("channel_revision")?;
        let alert_revision: Option<i64> = original.try_get("alert_revision")?;
        ensure!(
            matches!(old.status.as_str(), "failed" | "uncertain")
                && self
                    .alert_allows_delivery(&mut tx, &old, alert_revision, now)
                    .await?,
            NotificationStoreError::Conflict
        );
        let existing: Option<String> = sqlx::query_scalar(&self.sql("SELECT id FROM notification_deliveries WHERE parent_id=? AND created_at>=? ORDER BY created_at DESC LIMIT 1"))
            .bind(delivery_id).bind(now.saturating_sub(15)).fetch_optional(&mut **tx).await?;
        if let Some(id) = existing {
            tx.commit().await?;
            return Ok(id);
        }
        let channel = self
            .notification_channel_tx(&mut tx, owner, &old.channel_id)
            .await?;
        ensure!(channel.enabled == 1, NotificationStoreError::Conflict);
        let smtp: Option<SmtpProgress> = sqlx::query_as(
            &self
                .sql("SELECT accepted,refused FROM notification_smtp_progress WHERE delivery_id=?"),
        )
        .bind(delivery_id)
        .fetch_optional(&mut **tx)
        .await?;
        ensure!(
            smtp.is_none()
                || (channel.revision == original_channel_revision
                    && old.result_code.as_deref() != Some("smtp_partial_acceptance")),
            NotificationStoreError::Conflict
        );
        let message = serde_json::from_str(&crate::row::utf8(&original, "message")?)?;
        let id = self
            .queue_notification(
                &mut tx,
                &QueueRequest {
                    channel: &channel,
                    alert: old.alert_id.as_deref().zip(alert_revision),
                    source: "manual",
                    parent_id: Some(delivery_id),
                    message: &message,
                    at: now,
                    skip_reason: None,
                },
            )
            .await?;
        self.notification_audit(&mut tx, owner, "delivery_retry", &id, now)
            .await?;
        if let Some(smtp) = smtp {
            sqlx::query(&self.sql("INSERT INTO notification_smtp_progress(delivery_id,accepted,refused) VALUES(?,?,?)"))
                .bind(&id).bind(smtp.accepted).bind(smtp.refused).execute(&mut **tx).await?;
        }
        tx.commit().await?;
        Ok(id)
    }

    async fn notification_channel_tx(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        id: &str,
    ) -> Result<NotificationChannel> {
        sqlx::query_as(&self.sql("SELECT * FROM notification_channels WHERE owner=? AND id=?"))
            .bind(owner)
            .bind(id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(|| NotificationStoreError::NotFound.into())
    }

    pub(super) async fn queue_notification(
        &self,
        tx: &mut Transaction<'_, Any>,
        request: &QueueRequest<'_>,
    ) -> Result<String> {
        let encoded_message = serde_json::to_string(request.message)?;
        // 单条编码上限和活动、历史条数上限共同约束正文占用。
        ensure!(
            encoded_message.len() <= MAX_DELIVERY_MESSAGE_BYTES,
            NotificationStoreError::Invalid
        );
        let mut skip_reason = request.skip_reason;
        if skip_reason.is_none()
            && !self
                .notification_has_capacity(tx, &request.channel.owner)
                .await?
        {
            ensure!(
                request.alert.is_some() && request.parent_id.is_none(),
                NotificationStoreError::Capacity
            );
            skip_reason = Some("queue_capacity");
        }
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM notification_deliveries")
            .fetch_one(&mut **tx)
            .await?;
        if count >= MAX_DELIVERIES {
            // 触及总容量时优先淘汰最早完成的记录，为新告警保留空间。
            let oldest: Option<String> = sqlx::query_scalar(
                "SELECT id FROM notification_deliveries WHERE finished_at IS NOT NULL ORDER BY finished_at,id LIMIT 1",
            ).fetch_optional(&mut **tx).await?;
            let Some(oldest) = oldest else {
                return Err(NotificationStoreError::Capacity.into());
            };
            sqlx::query(&self.sql("DELETE FROM notification_deliveries WHERE id=?"))
                .bind(oldest)
                .execute(&mut **tx)
                .await?;
        }
        let id = Uuid::new_v4().to_string();
        let status = if skip_reason.is_some() {
            "suppressed"
        } else {
            "queued"
        };
        let finished_at = skip_reason.map(|_| request.at);
        let alert_id = request.alert.map(|alert| alert.0);
        let alert_revision = request.alert.map(|alert| alert.1);
        let deduplication_key = match request.alert {
            Some((alert, revision)) if request.parent_id.is_none() => {
                format!(
                    "{alert}:{revision}:{}:{}",
                    request.channel.id, request.source
                )
            }
            _ => id.clone(),
        };
        sqlx::query(&self.sql("INSERT INTO notification_deliveries (id,owner,channel_id,channel_name,channel_revision,alert_id,alert_revision,event_type,severity,status,source,attempts,max_attempts,created_at,next_at,expires_at,finished_at,result_code,parent_id,deduplication_key,message) VALUES(?,?,?,?,?,?,?,?,?,?,?,0,?,?,?,?,?,?,?,?,?)"))
            .bind(&id).bind(&request.channel.owner).bind(&request.channel.id).bind(&request.channel.name)
            .bind(request.channel.revision).bind(alert_id).bind(alert_revision).bind(&request.message.event_type)
            .bind(&request.message.severity).bind(status).bind(request.source)
            .bind(MAX_ATTEMPTS).bind(request.at).bind(request.at).bind(request.at.saturating_add(DELIVERY_TTL))
            .bind(finished_at).bind(skip_reason).bind(request.parent_id).bind(deduplication_key)
            .bind(encoded_message).execute(&mut **tx).await?;
        if skip_reason.is_some()
            && let Some(alert_id) = alert_id
        {
            self.count_suppressed_notifications(tx, alert_id, 1).await?;
        }
        Ok(id)
    }

    async fn notification_has_capacity(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
    ) -> Result<bool> {
        let counts = sqlx::query(&self.sql(
            "SELECT COUNT(*) AS active_count,COUNT(CASE WHEN owner=? THEN 1 END) AS owner_count
             FROM notification_deliveries WHERE status IN ('queued','retry_wait','sending')",
        ))
        .bind(owner)
        .fetch_one(&mut **tx)
        .await?;
        Ok(
            counts.try_get::<i64, _>("active_count")? < MAX_ACTIVE_DELIVERIES
                && counts.try_get::<i64, _>("owner_count")? < MAX_OWNER_DELIVERIES,
        )
    }
}

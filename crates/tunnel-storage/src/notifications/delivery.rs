//! 投递领取、租约围栏与有限历史清理

use super::{
    catalog::optional_policy,
    native::{query_for, text},
    *,
};
use sqlx::{FromRow, Row};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const GLOBAL_SEND_INTERVAL_MS: i64 = 250;

fn sendable_in_window(policy: Option<Option<String>>, now: i64) -> Result<bool> {
    match policy {
        Some(config) => Ok(!optional_policy(config.as_deref())?.in_quiet_hours(now)),
        None => Ok(false),
    }
}

/// 执行器读取的投递内容和渠道信息
pub(super) struct DeliveryData {
    pub delivery: NotificationDelivery,
    pub channel_revision: i64,
    pub alert_revision: Option<i64>,
    pub message: String,
}

macro_rules! delivery_data {
    ($row:ty) => {
        impl FromRow<'_, $row> for DeliveryData {
            fn from_row(row: &$row) -> sqlx::Result<Self> {
                Ok(Self {
                    delivery: NotificationDelivery::from_row(row)?,
                    channel_revision: row.try_get("channel_revision")?,
                    alert_revision: row.try_get("alert_revision")?,
                    message: text(row, "message")?,
                })
            }
        }
    };
}

delivery_data!(sqlx::sqlite::SqliteRow);
delivery_data!(sqlx::postgres::PgRow);
delivery_data!(sqlx::mysql::MySqlRow);

impl Database {
    /// 读取当前账号范围内可展示的投递记录
    pub async fn notification_deliveries(
        &self,
        owner: &str,
        channel_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<NotificationDelivery>> {
        let channel = channel_id.unwrap_or("");
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql("SELECT * FROM notification_deliveries WHERE owner=? AND (?='' OR channel_id=?) ORDER BY created_at DESC,id DESC LIMIT ?")))
            .bind(owner).bind(channel).bind(channel).bind(limit.clamp(1,500))
            .fetch_all(pool).await?
        }))
    }

    /// 原子认领一条到期投递，为完成回执分配本次执行身份
    pub async fn claim_notification(&self, lease_secs: i64) -> Result<Option<ClaimedDelivery>> {
        // 空队列轮询无需与配置、统计争用数据库写入窗口。
        let due: Option<i64> = native_read!(self, pool, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(self.sql(
                "SELECT next_at FROM notification_deliveries
             WHERE status IN ('queued','retry_wait','sending') AND next_at<=? LIMIT 1",
            )))
            .bind(tunnel_pki::now())
            .fetch_optional(pool)
            .await?
        });
        if due.is_none() {
            return Ok(None);
        }
        let mut tx = self.lock_native_notifications().await?;
        let now_ms = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        let now = now_ms.div_euclid(1000);
        let next_send: i64 = native_transaction!(tx, connection, {
            sqlx::query_scalar("SELECT epoch FROM notification_gate WHERE id=2")
                .fetch_one(connection)
                .await?
        });
        if next_send > now_ms {
            tx.commit().await?;
            return Ok(None);
        }
        self.expire_notification_attempts(&mut tx, now).await?;
        let row: Option<DeliveryData> = native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
            "SELECT d.* FROM notification_deliveries d JOIN notification_channels c ON c.id=d.channel_id AND c.owner=d.owner
             WHERE d.status IN ('queued','retry_wait','sending') AND d.attempts<d.max_attempts AND d.next_at<=?
               AND c.next_send_at<=?
               AND NOT EXISTS (SELECT 1 FROM notification_deliveries running
                 WHERE running.channel_id=d.channel_id AND running.status='sending' AND running.next_at>?)
             ORDER BY d.next_at,d.id LIMIT 1",
        )))
        .bind(now).bind(now).bind(now).fetch_optional(connection).await?
        });
        let Some(DeliveryData {
            mut delivery,
            channel_revision,
            alert_revision,
            message,
        }) = row
        else {
            tx.commit().await?;
            return Ok(None);
        };
        let channel: NotificationChannel = native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(
                self.sql("SELECT * FROM notification_channels WHERE owner=? AND id=?"),
            ))
            .bind(&delivery.owner)
            .bind(&delivery.channel_id)
            .fetch_one(connection)
            .await?
        });
        if channel.enabled != 1
            || channel.revision != channel_revision
            || !self
                .alert_allows_delivery(&mut tx, &delivery, alert_revision, now)
                .await?
        {
            self.suppress_notification(&mut tx, &delivery, now).await?;
            tx.commit().await?;
            return Ok(None);
        }
        let Ok(message) = NotificationMessage::parse(&message) else {
            // 无法读取的记录结束投递，避免阻塞同一工作队列。
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "UPDATE notification_deliveries SET status='failed',finished_at=?,result_code='invalid_message',
                     attempt_id=NULL,lease_until=NULL WHERE id=?",
                )))
                .bind(now).bind(&delivery.id).execute(connection).await?;
            });
            tx.commit().await?;
            return Ok(None);
        };
        let smtp = native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT accepted,refused FROM notification_smtp_progress WHERE delivery_id=?",
            )))
            .bind(&delivery.id)
            .fetch_optional(connection)
            .await?
        })
        .unwrap_or_default();
        let attempt_id = Uuid::new_v4().to_string();
        let lease_until = now
            .saturating_add(lease_secs.clamp(5, 90))
            .min(delivery.expires_at);
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE notification_deliveries SET status='sending',attempt_id=?,lease_until=?,next_at=?,result_code='dispatch_pending' WHERE id=?")))
            .bind(&attempt_id).bind(lease_until).bind(lease_until).bind(&delivery.id)
            .execute(connection).await?;
        });
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("UPDATE notification_channels SET next_send_at=? WHERE id=?"),
            ))
            .bind(now.saturating_add(2))
            .bind(&channel.id)
            .execute(connection)
            .await?;
        });
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("UPDATE notification_gate SET epoch=? WHERE id=2"),
            ))
            .bind(now_ms.saturating_add(GLOBAL_SEND_INTERVAL_MS))
            .execute(connection)
            .await?;
        });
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
        let mut tx = self.lock_native_notifications().await?;
        let now = tunnel_pki::now();
        let valid = native_transaction!(tx, connection, {
            query_for(&mut *connection, &self.sql(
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
        .try_map(|row| text(&row, "policy_config"))
        .fetch_optional(connection).await?
        });
        let sendable = sendable_in_window(valid, now)?;
        if sendable {
            // 清除待发送标识后，重领取的 SMTP 才需要按外部结果未知处理。
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE notification_deliveries SET attempts=attempts+1,result_code=NULL WHERE id=? AND attempt_id=?")))
                .bind(&lease.delivery.id)
                .bind(&lease.attempt_id)
                .execute(connection)
                .await?;
            });
        }
        tx.commit().await?;
        Ok(sendable)
    }

    /// 按本次认领信息提交投递结果，过期认领无法覆盖当前状态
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
        let mut tx = self.lock_native_notifications().await?;
        if status == "retry_wait"
            && let Some(alert_id) = &lease.delivery.alert_id
        {
            let current: Option<i64> = native_transaction!(tx, connection, {
                sqlx::query_scalar(sqlx::AssertSqlSafe(self.sql(
                    "SELECT a.revision FROM notification_alerts a JOIN notification_deliveries d
                 ON d.alert_id=a.id AND d.alert_revision=a.revision AND d.owner=a.owner
                 WHERE a.id=? AND d.id=?",
                )))
                .bind(alert_id)
                .bind(&lease.delivery.id)
                .fetch_optional(connection)
                .await?
            });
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
        let updated = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
            "UPDATE notification_deliveries SET status=?,next_at=?,finished_at=?,elapsed_ms=?,result_code=?,attempt_id=NULL,lease_until=NULL
             WHERE id=? AND attempt_id=? AND status='sending' AND lease_until>?",
        )))
        .bind(status).bind(next_at).bind(final_at).bind(elapsed_ms.max(0)).bind(result_code)
        .bind(&lease.delivery.id).bind(&lease.attempt_id).bind(finished_at)
        .execute(connection).await?.rows_affected()
        });
        let changed = updated == 1;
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
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(statement)))
                    .bind(&lease.delivery.id)
                    .bind(smtp.accepted)
                    .bind(smtp.refused)
                    .execute(connection)
                    .await?;
            });
        }
        tx.commit().await?;
        Ok(changed)
    }

    /// 复核关联告警的当前状态是否仍允许发送
    pub(super) async fn alert_allows_delivery(
        &self,
        tx: &mut NativeTransaction,
        delivery: &NotificationDelivery,
        revision: Option<i64>,
        now: i64,
    ) -> Result<bool> {
        let Some(id) = &delivery.alert_id else {
            return Ok(true);
        };
        let valid = native_transaction!(tx, connection, {
            query_for(&mut *connection, &self.sql(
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
        .try_map(|row| text(&row, "policy_config"))
        .fetch_optional(connection).await?
        });
        sendable_in_window(valid, now)
    }

    async fn suppress_notification(
        &self,
        tx: &mut NativeTransaction,
        delivery: &NotificationDelivery,
        at: i64,
    ) -> Result<()> {
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE notification_deliveries SET status='suppressed',finished_at=?,result_code='stale_configuration',attempt_id=NULL,lease_until=NULL WHERE id=?")))
            .bind(at).bind(&delivery.id).execute(connection).await?;
        });
        if let Some(alert_id) = &delivery.alert_id {
            self.count_suppressed_notifications(tx, alert_id, 1).await?;
        }
        Ok(())
    }
}

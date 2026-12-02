//! 任务结果和通知事件原子落库，随后分批推进规则状态。

use super::native::{query_for, text};
use super::{catalog::AlertRuleRow, *};
use sqlx::FromRow;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS notification_job_sequence (
    id BIGINT PRIMARY KEY, next_event BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS notification_job_events (
    event_order BIGINT PRIMARY KEY, run_id VARCHAR(36) NOT NULL UNIQUE,
    job_id VARCHAR(40) NOT NULL, status VARCHAR(16) NOT NULL,
    finished_at BIGINT NOT NULL, after_rule VARCHAR(36) NOT NULL
);
"#;

const KIND: &str = "job_failed";
const EARLIEST_EVENT: &str =
    "SELECT event_order FROM notification_job_events ORDER BY event_order LIMIT 1";
const RULE_BATCH: i64 = 8;
const EVENT_LIMIT: i64 = 4096;

struct JobEvent {
    event_order: i64,
    job_id: String,
    status: String,
    finished_at: i64,
    after_rule: String,
}

struct JobAlert {
    status: String,
    last_observed_at: i64,
    changed_at: i64,
    recovery_since: Option<i64>,
}

native_rows!(JobEvent {
    event_order: integer,
    job_id: text,
    status: text,
    finished_at: integer,
    after_rule: text,
});
native_rows!(JobAlert {
    status: text,
    changed_at: integer,
    last_observed_at: integer,
    recovery_since: integer,
});

impl Database {
    pub(crate) async fn queue_job_event(
        &self,
        tx: &mut NativeTransaction,
        run_id: &str,
        job_id: &str,
        status: &str,
        finished_at: i64,
    ) -> Result<()> {
        let subscribed: Option<i64> = native_transaction!(tx, connection, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(self.sql(
                "SELECT r.revision FROM notification_rules r
             JOIN accounts a ON a.username=r.owner
             LEFT JOIN account_access_state s ON s.owner=r.owner
             WHERE r.event_type='job_failed' AND r.enabled=1 AND a.role='admin'
               AND a.must_change=0 AND COALESCE(s.enabled,1)=1
               AND (r.resource IS NULL OR r.resource=?) LIMIT 1",
            )))
            .bind(job_id)
            .fetch_optional(connection)
            .await?
        });
        if subscribed.is_none() {
            return Ok(());
        }

        // 仅任务生产者锁定序号，消费时不占用这把锁。
        let seed = match self.backend {
            Backend::Mysql => {
                "INSERT INTO notification_job_sequence (id,next_event) VALUES(1,0) ON DUPLICATE KEY UPDATE id=id"
            }
            _ => {
                "INSERT INTO notification_job_sequence (id,next_event) VALUES(1,0) ON CONFLICT(id) DO NOTHING"
            }
        };
        // 获取序号后做当前读，避免 MySQL 的事务快照漏计其他生产者已提交的事件。
        let capacity_query = match self.backend {
            Backend::Mysql => {
                "SELECT event_order FROM notification_job_events ORDER BY event_order LIMIT 1 OFFSET ? FOR SHARE"
            }
            _ => {
                "SELECT event_order FROM notification_job_events ORDER BY event_order LIMIT 1 OFFSET ?"
            }
        };
        native_transaction!(tx, connection, {
            sqlx::query(seed).execute(&mut *connection).await?;
            sqlx::query("UPDATE notification_job_sequence SET next_event=next_event+1 WHERE id=1")
                .execute(&mut *connection)
                .await?;
            let overflow: Option<i64> =
                sqlx::query_scalar(sqlx::AssertSqlSafe(self.sql(capacity_query)))
                    .bind(EVENT_LIMIT - 1)
                    .fetch_optional(&mut *connection)
                    .await?;
            if overflow.is_some() {
                tracing::warn!(job_id, "任务通知事件达到容量上限，任务结果仍将保存");
                return Ok(());
            }
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO notification_job_events (event_order,run_id,job_id,status,finished_at,after_rule)
                 SELECT next_event,?,?,?,?,''
                 FROM notification_job_sequence WHERE id=1",
            )))
            .bind(run_id)
            .bind(job_id)
            .bind(status)
            .bind(finished_at)
            .execute(connection)
            .await?;
        });
        Ok(())
    }

    /// 每次处理最早事件的少量规则，规则变更和消费进度一并提交。
    pub async fn consume_job_notification(&self) -> Result<bool> {
        let queued: Option<i64> = native_read!(self, pool, {
            sqlx::query_scalar(EARLIEST_EVENT)
                .fetch_optional(pool)
                .await?
        });
        if queued.is_none() {
            return Ok(false);
        }
        let mut tx = self.lock_native_notifications().await?;
        let event: Option<JobEvent> = native_transaction!(tx, connection, {
            sqlx::query_as(
                "SELECT event_order,job_id,status,finished_at,after_rule
             FROM notification_job_events ORDER BY event_order LIMIT 1",
            )
            .fetch_optional(connection)
            .await?
        });
        let Some(event) = event else {
            tx.commit().await?;
            return Ok(false);
        };
        let rows = native_transaction!(tx, connection, {
            query_for(&mut *connection, &self.sql(
            "SELECT r.*,p.config AS policy_config FROM notification_rules r
             LEFT JOIN notification_rule_policies p ON p.rule_id=r.id
             JOIN accounts a ON a.username=r.owner LEFT JOIN account_access_state s ON s.owner=r.owner
             WHERE r.event_type='job_failed' AND r.id>? AND r.enabled=1
               AND a.role='admin' AND a.must_change=0 AND COALESCE(s.enabled,1)=1
               AND (r.resource IS NULL OR r.resource=?)
             ORDER BY r.id LIMIT ?",
        ))
        .bind(&event.after_rule)
        .bind(&event.job_id)
        .bind(RULE_BATCH)
        .try_map(|row| AlertRuleRow::from_row(&row))
        .fetch_all(connection)
        .await?
        });
        let mut after_rule = String::new();
        let last_batch = (rows.len() as i64) < RULE_BATCH;
        for row in rows {
            let rule: AlertRule = row.try_into()?;
            let at = event.finished_at.div_euclid(1000);
            let prior = self.job_alert(&mut tx, &rule, &event.job_id).await?;
            let at = prior
                .as_ref()
                .map_or(at, |prior| at.max(prior.last_observed_at));
            if let Some(prior) = prior {
                self.advance_job_threshold(&mut tx, &rule, &event.job_id, &prior, at)
                    .await?;
            }
            let observation = job_observation(&rule, &event.job_id, event.status != "success", at);
            self.apply_alert_tx(&mut tx, &rule, &observation, None)
                .await?;
            after_rule = rule.id;
        }
        if last_batch {
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(
                    self.sql("DELETE FROM notification_job_events WHERE event_order=?"),
                ))
                .bind(event.event_order)
                .execute(connection)
                .await?;
            });
        } else {
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "UPDATE notification_job_events SET after_rule=? WHERE event_order=?",
                )))
                .bind(after_rule)
                .bind(event.event_order)
                .execute(connection)
                .await?;
            });
        }
        tx.commit().await?;
        Ok(true)
    }

    /// 事件用完后，只推进已持久化的等待和恢复窗口。
    pub async fn settle_job_notifications(&self, now: i64) -> Result<()> {
        let due: Option<i64> = native_read!(self, pool, {
            sqlx::query_scalar(
            "SELECT a.revision FROM notification_alerts a JOIN notification_rules r ON r.id=a.rule_id
             WHERE r.event_type='job_failed' AND a.rule_revision=r.revision AND r.enabled=1
               AND (a.status='pending' OR a.recovery_since IS NOT NULL) LIMIT 1",
        )
        .fetch_optional(pool)
        .await?
        });
        if due.is_none() {
            return Ok(());
        }
        let mut tx = self.lock_native_notifications().await?;
        let rows: Vec<(AlertRuleRow, String, JobAlert)> = native_transaction!(tx, connection, {
            query_for(
                &mut *connection,
                &self.sql(
                    "SELECT r.*,p.config AS policy_config,a.resource AS job_resource,
                    a.status,a.changed_at,a.last_observed_at,a.recovery_since
             FROM notification_alerts a JOIN notification_rules r ON r.id=a.rule_id
             JOIN accounts account ON account.username=r.owner
             LEFT JOIN account_access_state access ON access.owner=r.owner
             LEFT JOIN notification_rule_policies p ON p.rule_id=r.id
             WHERE r.event_type='job_failed' AND a.rule_revision=r.revision AND r.enabled=1
               AND account.role='admin' AND account.must_change=0 AND COALESCE(access.enabled,1)=1
               AND ((a.status='pending' AND a.changed_at+r.fire_after_secs<=?)
                 OR (a.status='firing' AND a.recovery_since+r.recover_after_secs<=?))
               AND NOT EXISTS (SELECT event_order FROM notification_job_events LIMIT 1)
             ORDER BY a.last_observed_at,a.id LIMIT ?",
                ),
            )
            .bind(now)
            .bind(now)
            .bind(RULE_BATCH)
            .try_map(|row| {
                Ok((
                    AlertRuleRow::from_row(&row)?,
                    text(&row, "job_resource")?,
                    JobAlert::from_row(&row)?,
                ))
            })
            .fetch_all(connection)
            .await?
        });
        for (row, job_id, prior) in rows {
            let rule = row.try_into()?;
            self.advance_job_threshold(&mut tx, &rule, &job_id, &prior, now)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn job_alert(
        &self,
        tx: &mut NativeTransaction,
        rule: &AlertRule,
        job_id: &str,
    ) -> Result<Option<JobAlert>> {
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT status,changed_at,last_observed_at,recovery_since FROM notification_alerts
             WHERE rule_id=? AND resource=? AND rule_revision=?",
            )))
            .bind(&rule.id)
            .bind(job_id)
            .bind(rule.revision)
            .fetch_optional(connection)
            .await?
        }))
    }

    async fn advance_job_threshold(
        &self,
        tx: &mut NativeTransaction,
        rule: &AlertRule,
        job_id: &str,
        prior: &JobAlert,
        at: i64,
    ) -> Result<()> {
        let transition = match (prior.status.as_str(), prior.recovery_since) {
            ("pending", _) => Some((true, prior.changed_at.saturating_add(rule.fire_after_secs))),
            ("firing", Some(since)) => Some((false, since.saturating_add(rule.recover_after_secs))),
            _ => None,
        };
        if let Some((active, due)) = transition.filter(|(_, due)| *due <= at) {
            let observation =
                job_observation(rule, job_id, active, due.max(prior.last_observed_at));
            self.apply_alert_tx(tx, rule, &observation, None).await?;
        }
        Ok(())
    }
}

fn job_observation(rule: &AlertRule, job_id: &str, active: bool, at: i64) -> AlertObservation {
    let text = if active {
        "定时任务执行失败"
    } else {
        "定时任务恢复"
    };
    AlertObservation {
        owner: rule.owner.clone(),
        resource: job_id.into(),
        event_type: KIND.into(),
        active,
        at,
        continuous_since: None,
        title: text.into(),
        body: text.into(),
    }
}

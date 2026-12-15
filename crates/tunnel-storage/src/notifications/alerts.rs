//! 告警去抖、代次切换及事务内投递展开

use super::{native::query_for, queue::QueueRequest, *};
use sqlx::{FromRow, Row};
use uuid::Uuid;

const MAX_ALERTS_PER_RULE: i64 = 1000;

mod suppression;

impl Database {
    /// 读取账号范围的告警状态列表
    pub async fn alert_instances(&self, owner: &str, limit: i64) -> Result<Vec<AlertInstance>> {
        let mut alerts: Vec<AlertInstance> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql("SELECT * FROM notification_alerts WHERE owner=? ORDER BY changed_at DESC,id DESC LIMIT ?")))
            .bind(owner).bind(limit.clamp(1,500)).fetch_all(pool).await?
        });
        let names = self
            .notification_names(
                owner,
                alerts
                    .iter()
                    .map(|alert| (alert.event_type.as_str(), alert.resource.as_str())),
            )
            .await?;
        for alert in &mut alerts {
            alert.resource_name = Some(names.get(&alert.event_type, &alert.resource));
        }
        Ok(alerts)
    }

    /// 按规则评估一次告警观测，状态与对应通知在事务中推进
    pub async fn observe_alert(
        &self,
        rule: &AlertRule,
        observation: &AlertObservation,
    ) -> Result<()> {
        self.apply_alert(rule, observation, None).await
    }

    /// 读取当前规则后处理指标观测
    pub async fn observe_metric_alert(
        &self,
        rule: &AlertRule,
        observation: &AlertObservation,
        value: f64,
    ) -> Result<()> {
        // 客户端均值保留小数，避免 75.8% 被向下取整后提前命中 75% 的恢复阈值。
        anyhow::ensure!(
            value.is_finite() && value >= 0.0,
            NotificationStoreError::Invalid
        );
        self.apply_alert(rule, observation, Some(value)).await
    }

    async fn apply_alert(
        &self,
        rule: &AlertRule,
        observation: &AlertObservation,
        metric: Option<f64>,
    ) -> Result<()> {
        let mut tx = self.lock_native_notifications().await?;
        self.apply_alert_tx(&mut tx, rule, observation, metric)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// 在调用方事务中比较并推进告警实例状态
    pub(super) async fn apply_alert_tx(
        &self,
        tx: &mut NativeTransaction,
        rule: &AlertRule,
        observation: &AlertObservation,
        metric: Option<f64>,
    ) -> Result<()> {
        if rule.owner != observation.owner
            || rule.event_type != observation.event_type
            || rule
                .resource
                .as_ref()
                .is_some_and(|resource| resource != &observation.resource)
        {
            return Ok(());
        }
        let current: Option<i64> = native_transaction!(tx, connection, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(self.sql(
                "SELECT r.revision FROM notification_rules r JOIN accounts a ON a.username=r.owner
             LEFT JOIN account_access_state s ON s.owner=r.owner
             WHERE r.owner=? AND r.id=? AND r.revision=? AND r.enabled=1 AND a.must_change=0
               AND COALESCE(s.enabled,1)=1 AND (a.role='admin' OR (?=0 AND a.role='user'))",
            )))
            .bind(&rule.owner)
            .bind(&rule.id)
            .bind(rule.revision)
            .bind(i64::from(RulePolicy::is_admin_event(&rule.event_type)))
            .fetch_optional(connection)
            .await?
        });
        if current.is_none() {
            return Ok(());
        }
        let existing = native_transaction!(tx, connection, {
            query_for(
                &mut *connection,
                &self.sql("SELECT * FROM notification_alerts WHERE rule_id=? AND resource=?"),
            )
            .bind(&rule.id)
            .bind(&observation.resource)
            .try_map(|row| {
                Ok((
                    AlertInstance::from_row(&row)?,
                    row.try_get::<i64, _>("rule_revision")?,
                    row.try_get::<Option<i64>, _>("recovery_since")?,
                ))
            })
            .fetch_optional(connection)
            .await?
        });
        let (prior, behind, recovery_since) = match existing {
            Some((alert, revision, recovery_since)) => {
                (Some(alert), revision != rule.revision, recovery_since)
            }
            None => (None, false, None),
        };
        if prior
            .as_ref()
            .is_some_and(|alert| observation.at < alert.last_observed_at)
        {
            return Ok(());
        }
        let interrupted = prior.as_ref().is_some_and(|alert| {
            observation
                .continuous_since
                .is_some_and(|since| since > alert.last_observed_at)
        }) || metric.is_some()
            && rule.policy.metric.as_ref().is_some_and(|policy| {
                prior.as_ref().is_some_and(|alert| {
                    observation.at.saturating_sub(alert.last_observed_at)
                        > i64::from(policy.window_secs) + 10
                })
            });
        let active = match (metric, &rule.policy.metric) {
            (Some(value), Some(policy))
                if !behind && prior.as_ref().is_some_and(|alert| alert.status == "firing") =>
            {
                value > policy.recovery as f64
            }
            (Some(value), Some(policy)) => value >= policy.trigger as f64,
            _ => observation.active,
        };
        let Some(change) = progress(
            rule,
            observation,
            active,
            prior.as_ref().filter(|_| !behind),
            recovery_since.filter(|_| !behind && !interrupted),
            interrupted,
        ) else {
            if behind {
                native_transaction!(tx, connection, {
                    sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE notification_alerts SET status='resolved',rule_revision=?,revision=revision+1,changed_at=?,last_observed_at=?,recovery_since=NULL WHERE rule_id=? AND resource=?")))
                    .bind(rule.revision).bind(observation.at).bind(observation.at).bind(&rule.id).bind(&observation.resource)
                    .execute(connection).await?;
                });
                if let Some(alert) = &prior {
                    self.suppress_superseded_deliveries(
                        tx,
                        &alert.id,
                        alert.revision + 1,
                        observation.at,
                    )
                    .await?;
                }
            }
            return Ok(());
        };
        let at = observation.at;
        let active_since = prior
            .as_ref()
            .filter(|alert| alert.status == "firing" && change.status == "resolved")
            .map_or(at, |alert| alert.changed_at);
        let (id, revision) = if let Some(alert) = prior {
            let transitioned = behind
                || alert.status != change.status
                || change.source.is_some()
                || (interrupted && change.status == "pending");
            let revision = alert.revision + i64::from(transitioned);
            let changed_at = if transitioned { at } else { alert.changed_at };
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE notification_alerts SET rule_revision=?,event_type=?,severity=?,status=?,revision=?,last_observed_at=?,changed_at=?,recovery_since=? WHERE id=?")))
                .bind(rule.revision).bind(&rule.event_type).bind(&rule.severity).bind(change.status)
                .bind(revision).bind(at).bind(changed_at).bind(change.recovery_since).bind(&alert.id)
                .execute(connection).await?;
            });
            if transitioned {
                self.suppress_superseded_deliveries(tx, &alert.id, revision, at)
                    .await?;
            }
            (alert.id, revision)
        } else {
            let count: i64 = native_transaction!(tx, connection, {
                sqlx::query_scalar(sqlx::AssertSqlSafe(
                    self.sql("SELECT COUNT(*) FROM notification_alerts WHERE rule_id=?"),
                ))
                .bind(&rule.id)
                .fetch_one(connection)
                .await?
            });
            if count >= MAX_ALERTS_PER_RULE {
                return Ok(());
            }
            let id = Uuid::new_v4().to_string();
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql("INSERT INTO notification_alerts (id,owner,rule_id,rule_revision,resource,event_type,severity,status,revision,last_observed_at,changed_at,recovery_since,suppressed) VALUES(?,?,?,?,?,?,?,?,1,?,?,NULL,0)")))
                .bind(&id).bind(&rule.owner).bind(&rule.id).bind(rule.revision).bind(&observation.resource)
                .bind(&rule.event_type).bind(&rule.severity).bind(change.status).bind(at).bind(at)
                .execute(connection).await?;
            });
            (id, 1)
        };
        if let Some(source) = change.source {
            self.record_alert_history(tx, rule, observation, change.status, active_since)
                .await?;
            self.expand_alert(
                tx,
                AlertEvent {
                    id: &id,
                    revision,
                    source,
                    rule,
                    observation,
                },
            )
            .await?;
        }
        Ok(())
    }

    async fn expand_alert(&self, tx: &mut NativeTransaction, event: AlertEvent<'_>) -> Result<()> {
        let AlertEvent {
            id,
            revision,
            source,
            rule,
            observation,
        } = event;
        let channels: Vec<NotificationChannel> = native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
            "SELECT c.* FROM notification_channels c JOIN notification_rule_channels rc ON rc.channel_id=c.id AND rc.owner=c.owner
             WHERE rc.rule_id=? AND rc.owner=? ORDER BY c.id LIMIT 8",
        )))
        .bind(&rule.id).bind(&rule.owner).fetch_all(connection).await?
        });
        let message = NotificationMessage {
            phase: source.into(),
            title: observation.title.clone(),
            body: observation.body.clone(),
            // 发送和重试共用入队时的名称快照，主键仍用于状态推进及规则去重。
            resource: self.notification_name_tx(tx, observation, id).await?,
            event_type: observation.event_type.clone(),
            severity: rule.severity.clone(),
        };
        message.validate()?;
        let mut suppressed = 0_i64;
        for channel in &channels {
            let skip_reason = if channel.enabled != 1 {
                Some("channel_disabled")
            } else if rule.muted_at(observation.at) {
                Some("rule_muted")
            } else {
                self.alert_suppression(tx, &event, channel).await?
            };
            let result = self
                .queue_notification(
                    tx,
                    &QueueRequest {
                        channel,
                        alert: Some((id, revision)),
                        source,
                        parent_id: None,
                        message: &message,
                        at: observation.at,
                        skip_reason,
                    },
                )
                .await;
            match result {
                Ok(_) => {}
                Err(error) if error.downcast_ref() == Some(&NotificationStoreError::Capacity) => {
                    suppressed += 1
                }
                Err(error) => return Err(error),
            }
        }
        self.count_suppressed_notifications(tx, id, suppressed)
            .await?;
        Ok(())
    }
}

struct Change {
    status: &'static str,
    recovery_since: Option<i64>,
    source: Option<&'static str>,
}

struct AlertEvent<'a> {
    id: &'a str,
    revision: i64,
    source: &'a str,
    rule: &'a AlertRule,
    observation: &'a AlertObservation,
}

fn progress(
    rule: &AlertRule,
    observation: &AlertObservation,
    active: bool,
    prior: Option<&AlertInstance>,
    recovery_since: Option<i64>,
    interrupted: bool,
) -> Option<Change> {
    let status = prior.map(|instance| instance.status.as_str());
    let at = observation.at;
    let pending_since = prior
        .filter(|instance| !interrupted && instance.status == "pending")
        .map_or(at, |instance| instance.changed_at);
    let recovering_since = recovery_since.unwrap_or(at);
    let change = match (status, active) {
        (Some("firing"), true) => Change {
            status: "firing",
            recovery_since: None,
            source: None,
        },
        (Some("firing"), false)
            if at.saturating_sub(recovering_since) >= rule.recover_after_secs =>
        {
            Change {
                status: "resolved",
                recovery_since: None,
                source: Some("recovery"),
            }
        }
        (Some("firing"), false) => Change {
            status: "firing",
            recovery_since: Some(recovering_since),
            source: None,
        },
        (Some("pending"), false) => Change {
            status: "resolved",
            recovery_since: None,
            source: None,
        },
        (_, true) if at.saturating_sub(pending_since) >= rule.fire_after_secs => Change {
            status: "firing",
            recovery_since: None,
            source: Some("fault"),
        },
        (_, true) => Change {
            status: "pending",
            recovery_since: None,
            source: None,
        },
        _ => return None,
    };
    Some(change)
}

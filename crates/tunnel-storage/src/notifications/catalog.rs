//! 渠道和规则的租户级查询、关联与乐观更新

use super::native::{query_for, text};
use super::*;
use sqlx::FromRow;
use uuid::Uuid;

mod channel;
mod rows;
pub(super) use rows::{AlertRuleRow, optional_policy};

impl Database {
    /// 读取账号范围内的告警规则及关联渠道
    pub async fn alert_rules(&self, owner: &str) -> Result<Vec<AlertRule>> {
        let rows =
            native_read!(self, pool, {
                query_for(pool, &self.sql(
                "SELECT r.*, c.channel_id, p.config AS policy_config FROM notification_rules r
             LEFT JOIN notification_rule_channels c ON c.rule_id=r.id AND c.owner=r.owner
             LEFT JOIN notification_rule_policies p ON p.rule_id=r.id
             WHERE r.owner=? ORDER BY r.name,r.id,c.channel_id LIMIT 800",
            ))
            .bind(owner)
            .try_map(|row| Ok((AlertRuleRow::from_row(&row)?, text(&row, "channel_id")?)))
            .fetch_all(pool)
            .await?
            });
        let mut rules = load_alert_rules(rows)?;
        self.fill_rule_names(owner, &mut rules).await?;
        Ok(rules)
    }

    /// 按账号与编号读取单条告警规则
    pub async fn alert_rule(&self, owner: &str, id: &str) -> Result<Option<AlertRule>> {
        let rows =
            native_read!(self, pool, {
                query_for(pool, &self.sql(
                "SELECT r.*, c.channel_id, p.config AS policy_config FROM notification_rules r
             LEFT JOIN notification_rule_channels c ON c.rule_id=r.id AND c.owner=r.owner
             LEFT JOIN notification_rule_policies p ON p.rule_id=r.id
             WHERE r.owner=? AND r.id=? ORDER BY c.channel_id LIMIT 8",
            ))
            .bind(owner)
            .bind(id)
            .try_map(|row| Ok((AlertRuleRow::from_row(&row)?, text(&row, "channel_id")?)))
            .fetch_all(pool)
            .await?
            });
        let mut rules = load_alert_rules(rows)?;
        self.fill_rule_names(owner, &mut rules).await?;
        Ok(rules.pop())
    }

    /// 校验规则和渠道归属后持久登记
    pub async fn create_alert_rule(&self, rule: &AlertRule) -> Result<()> {
        validate_rule(rule)?;
        let mut tx = self.lock_native_notifications().await?;
        let count: i64 = native_transaction!(tx, connection, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(
                self.sql("SELECT COUNT(*) FROM notification_rules WHERE owner=?"),
            ))
            .bind(&rule.owner)
            .fetch_one(connection)
            .await?
        });
        ensure!(count < MAX_RULES, NotificationStoreError::Capacity);
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql("INSERT INTO notification_rules (id,owner,name,event_type,severity,resource,enabled,fire_after_secs,recover_after_secs,mute_until,revision) VALUES(?,?,?,?,?,?,?,?,?,?,1)")))
            .bind(&rule.id).bind(&rule.owner).bind(&rule.name).bind(&rule.event_type).bind(&rule.severity)
            .bind(&rule.resource).bind(rule.enabled).bind(rule.fire_after_secs)
            .bind(rule.recover_after_secs).bind(rule.mute_until).execute(connection).await.map_err(classify)?;
        });
        self.store_rule_channels(&mut tx, rule).await?;
        self.store_rule_policy(&mut tx, rule).await?;
        self.notification_audit(
            &mut tx,
            &rule.owner,
            "rule_create",
            &rule.id,
            tunnel_pki::now(),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// 校验预期修订及关联渠道后更新规则
    pub async fn update_alert_rule(&self, rule: &AlertRule) -> Result<bool> {
        validate_rule(rule)?;
        let mut tx = self.lock_native_notifications().await?;
        let changed = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE notification_rules SET name=?,event_type=?,severity=?,resource=?,enabled=?,fire_after_secs=?,recover_after_secs=?,mute_until=?,revision=revision+1 WHERE owner=? AND id=? AND revision=?")))
            .bind(&rule.name).bind(&rule.event_type).bind(&rule.severity).bind(&rule.resource)
            .bind(rule.enabled).bind(rule.fire_after_secs).bind(rule.recover_after_secs).bind(rule.mute_until)
            .bind(&rule.owner).bind(&rule.id).bind(rule.revision).execute(connection).await.map_err(classify)?
            .rows_affected()
        }) == 1;
        if changed {
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "DELETE FROM notification_rule_channels WHERE owner=? AND rule_id=?",
                )))
                .bind(&rule.owner)
                .bind(&rule.id)
                .execute(connection)
                .await?;
            });
            self.store_rule_channels(&mut tx, rule).await?;
            self.store_rule_policy(&mut tx, rule).await?;
            self.notification_audit(
                &mut tx,
                &rule.owner,
                "rule_update",
                &rule.id,
                tunnel_pki::now(),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(changed)
    }

    /// 按账号和修订删除告警规则，拒绝并发覆盖
    pub async fn delete_alert_rule(&self, owner: &str, id: &str, revision: i64) -> Result<bool> {
        let mut tx = self.lock_native_notifications().await?;
        let matches: Option<i64> = native_transaction!(tx, connection, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(self.sql(
                "SELECT revision FROM notification_rules WHERE owner=? AND id=? AND revision=?",
            )))
            .bind(owner)
            .bind(id)
            .bind(revision)
            .fetch_optional(connection)
            .await?
        });
        if matches.is_none() {
            tx.commit().await?;
            return Ok(false);
        }
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "DELETE FROM notification_rule_channels WHERE owner=? AND rule_id=?",
            )))
            .bind(owner)
            .bind(id)
            .execute(connection)
            .await?;
        });
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("DELETE FROM notification_rules WHERE owner=? AND id=?"),
            ))
            .bind(owner)
            .bind(id)
            .execute(connection)
            .await?;
        });
        self.notification_audit(&mut tx, owner, "rule_delete", id, tunnel_pki::now())
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn store_rule_channels(
        &self,
        tx: &mut NativeTransaction,
        rule: &AlertRule,
    ) -> Result<()> {
        for id in &rule.channel_ids {
            let inserted = native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql("INSERT INTO notification_rule_channels (owner,rule_id,channel_id) SELECT owner,?,id FROM notification_channels WHERE owner=? AND id=?")))
                .bind(&rule.id).bind(&rule.owner).bind(id).execute(connection).await.map_err(classify)?.rows_affected()
            });
            ensure!(inserted == 1, NotificationStoreError::Invalid);
        }
        Ok(())
    }

    async fn store_rule_policy(&self, tx: &mut NativeTransaction, rule: &AlertRule) -> Result<()> {
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("DELETE FROM notification_rule_policies WHERE rule_id=?"),
            ))
            .bind(&rule.id)
            .execute(connection)
            .await?;
        });
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO notification_rule_policies(rule_id,config) VALUES(?,?)",
            )))
            .bind(&rule.id)
            .bind(serde_json::to_string(&rule.policy)?)
            .execute(connection)
            .await?;
        });
        Ok(())
    }

    /// 查询账号作用域的通知相关审计记录
    pub(super) async fn notification_audit(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        action: &str,
        subject: &str,
        at: i64,
    ) -> Result<()> {
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql("INSERT INTO notification_audit (id,owner,action,subject,happened_at) VALUES(?,?,?,?,?)")))
            .bind(Uuid::new_v4().to_string()).bind(owner).bind(action).bind(subject).bind(at)
            .execute(connection).await?;
        });
        Ok(())
    }
}

fn load_alert_rules(rows: Vec<(AlertRuleRow, Option<String>)>) -> Result<Vec<AlertRule>> {
    let mut rules: Vec<AlertRule> = Vec::new();
    for (row, channel_id) in rows {
        if rules.last().is_none_or(|rule| rule.id != row.id) {
            rules.push(row.try_into()?);
        }
        if let (Some(rule), Some(channel_id)) = (rules.last_mut(), channel_id) {
            rule.channel_ids.push(channel_id);
        }
    }
    Ok(rules)
}

fn validate_rule(row: &AlertRule) -> Result<()> {
    row.policy.validate(&row.event_type)?;
    let mut ids = std::collections::HashSet::new();
    ensure!(
        Uuid::parse_str(&row.id).is_ok()
            && valid_name(&row.name)
            && valid_code(&row.event_type, 40)
            && matches!(row.severity.as_str(), "info" | "warning" | "critical")
            && row.resource.as_ref().is_none_or(|s| !s.is_empty()
                && s.len() <= 128
                && !s.chars().any(char::is_control))
            && matches!(row.enabled, 0 | 1)
            && (0..=86_400).contains(&row.fire_after_secs)
            && (0..=86_400).contains(&row.recover_after_secs)
            && row.mute_until >= 0
            && row.channel_ids.len() <= MAX_CHANNELS_PER_RULE
            && (!row.channel_ids.is_empty() || RulePolicy::is_runtime_event(&row.event_type))
            && row
                .channel_ids
                .iter()
                .all(|id| Uuid::parse_str(id).is_ok() && ids.insert(id)),
        NotificationStoreError::Invalid
    );
    Ok(())
}

fn valid_name(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 120 && !name.chars().any(char::is_control)
}

fn classify(error: sqlx::Error) -> anyhow::Error {
    if error
        .as_database_error()
        .is_some_and(|err| err.is_unique_violation() || err.is_foreign_key_violation())
    {
        NotificationStoreError::Conflict.into()
    } else {
        error.into()
    }
}

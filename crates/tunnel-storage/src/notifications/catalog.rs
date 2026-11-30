//! 渠道和规则的租户级查询、关联与乐观更新

use super::*;
use sqlx::{Row, ValueRef, any::AnyRow};
use uuid::Uuid;

impl Database {
    pub async fn notification_channels(&self, owner: &str) -> Result<Vec<NotificationChannel>> {
        Ok(sqlx::query_as(
            &self
                .sql("SELECT * FROM notification_channels WHERE owner=? ORDER BY name,id LIMIT 32"),
        )
        .bind(owner)
        .fetch_all(self.read_pool())
        .await?)
    }

    pub async fn notification_channel(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<Option<NotificationChannel>> {
        Ok(
            sqlx::query_as(&self.sql("SELECT * FROM notification_channels WHERE owner=? AND id=?"))
                .bind(owner)
                .bind(id)
                .fetch_optional(self.read_pool())
                .await?,
        )
    }

    pub async fn create_notification_channel(&self, channel: &NotificationChannel) -> Result<()> {
        validate_channel(channel)?;
        let mut tx = self.lock_notifications().await?;
        let count: i64 = sqlx::query_scalar(
            &self.sql("SELECT COUNT(*) FROM notification_channels WHERE owner=?"),
        )
        .bind(&channel.owner)
        .fetch_one(&mut **tx)
        .await?;
        ensure!(count < MAX_CHANNELS, NotificationStoreError::Capacity);
        sqlx::query(&self.sql("INSERT INTO notification_channels (id,owner,name,kind,sealed_config,enabled,revision,next_send_at,next_test_at) VALUES(?,?,?,?,?,?,1,0,0)"))
            .bind(&channel.id).bind(&channel.owner).bind(&channel.name).bind(&channel.kind)
            .bind(&channel.sealed_config).bind(channel.enabled).execute(&mut **tx).await.map_err(classify)?;
        self.notification_audit(
            &mut tx,
            &channel.owner,
            "channel_create",
            &channel.id,
            tunnel_pki::now(),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn update_notification_channel(&self, channel: &NotificationChannel) -> Result<bool> {
        validate_channel(channel)?;
        let mut tx = self.lock_notifications().await?;
        let changed = sqlx::query(&self.sql("UPDATE notification_channels SET name=?,kind=?,sealed_config=?,enabled=?,revision=revision+1 WHERE owner=? AND id=? AND revision=?"))
            .bind(&channel.name).bind(&channel.kind).bind(&channel.sealed_config).bind(channel.enabled)
            .bind(&channel.owner).bind(&channel.id).bind(channel.revision)
            .execute(&mut **tx).await.map_err(classify)?.rows_affected() == 1;
        if changed {
            self.notification_audit(
                &mut tx,
                &channel.owner,
                "channel_update",
                &channel.id,
                tunnel_pki::now(),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(changed)
    }

    pub async fn delete_notification_channel(
        &self,
        owner: &str,
        id: &str,
        revision: i64,
    ) -> Result<bool> {
        let mut tx = self.lock_notifications().await?;
        let changed = sqlx::query(&self.sql("DELETE FROM notification_channels WHERE owner=? AND id=? AND revision=? AND NOT EXISTS (SELECT 1 FROM notification_rule_channels WHERE owner=? AND channel_id=?)"))
            .bind(owner).bind(id).bind(revision).bind(owner).bind(id)
            .execute(&mut **tx).await.map_err(classify)?.rows_affected() == 1;
        if changed {
            self.notification_audit(&mut tx, owner, "channel_delete", id, tunnel_pki::now())
                .await?;
        }
        tx.commit().await?;
        Ok(changed)
    }

    pub async fn alert_rules(&self, owner: &str) -> Result<Vec<AlertRule>> {
        let rows = sqlx::query(&self.sql(
            "SELECT r.*, c.channel_id, p.config AS policy_config FROM notification_rules r
             LEFT JOIN notification_rule_channels c ON c.rule_id=r.id AND c.owner=r.owner
             LEFT JOIN notification_rule_policies p ON p.rule_id=r.id
             WHERE r.owner=? ORDER BY r.name,r.id,c.channel_id LIMIT 800",
        ))
        .bind(owner)
        .fetch_all(self.read_pool())
        .await?;
        load_alert_rules(rows)
    }

    pub async fn alert_rule(&self, owner: &str, id: &str) -> Result<Option<AlertRule>> {
        let rows = sqlx::query(&self.sql(
            "SELECT r.*, c.channel_id, p.config AS policy_config FROM notification_rules r
             LEFT JOIN notification_rule_channels c ON c.rule_id=r.id AND c.owner=r.owner
             LEFT JOIN notification_rule_policies p ON p.rule_id=r.id
             WHERE r.owner=? AND r.id=? ORDER BY c.channel_id LIMIT 8",
        ))
        .bind(owner)
        .bind(id)
        .fetch_all(self.read_pool())
        .await?;
        Ok(load_alert_rules(rows)?.pop())
    }

    pub async fn create_alert_rule(&self, rule: &AlertRule) -> Result<()> {
        validate_rule(rule)?;
        let mut tx = self.lock_notifications().await?;
        let count: i64 =
            sqlx::query_scalar(&self.sql("SELECT COUNT(*) FROM notification_rules WHERE owner=?"))
                .bind(&rule.owner)
                .fetch_one(&mut **tx)
                .await?;
        ensure!(count < MAX_RULES, NotificationStoreError::Capacity);
        sqlx::query(&self.sql("INSERT INTO notification_rules (id,owner,name,event_type,severity,resource,enabled,fire_after_secs,recover_after_secs,mute_until,revision) VALUES(?,?,?,?,?,?,?,?,?,?,1)"))
            .bind(&rule.id).bind(&rule.owner).bind(&rule.name).bind(&rule.event_type).bind(&rule.severity)
            .bind(&rule.resource).bind(rule.enabled).bind(rule.fire_after_secs)
            .bind(rule.recover_after_secs).bind(rule.mute_until).execute(&mut **tx).await.map_err(classify)?;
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

    pub async fn update_alert_rule(&self, rule: &AlertRule) -> Result<bool> {
        validate_rule(rule)?;
        let mut tx = self.lock_notifications().await?;
        let changed = sqlx::query(&self.sql("UPDATE notification_rules SET name=?,event_type=?,severity=?,resource=?,enabled=?,fire_after_secs=?,recover_after_secs=?,mute_until=?,revision=revision+1 WHERE owner=? AND id=? AND revision=?"))
            .bind(&rule.name).bind(&rule.event_type).bind(&rule.severity).bind(&rule.resource)
            .bind(rule.enabled).bind(rule.fire_after_secs).bind(rule.recover_after_secs).bind(rule.mute_until)
            .bind(&rule.owner).bind(&rule.id).bind(rule.revision).execute(&mut **tx).await.map_err(classify)?
            .rows_affected() == 1;
        if changed {
            sqlx::query(
                &self.sql("DELETE FROM notification_rule_channels WHERE owner=? AND rule_id=?"),
            )
            .bind(&rule.owner)
            .bind(&rule.id)
            .execute(&mut **tx)
            .await?;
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

    pub async fn delete_alert_rule(&self, owner: &str, id: &str, revision: i64) -> Result<bool> {
        let mut tx = self.lock_notifications().await?;
        let matches: Option<String> = sqlx::query_scalar(
            &self.sql("SELECT id FROM notification_rules WHERE owner=? AND id=? AND revision=?"),
        )
        .bind(owner)
        .bind(id)
        .bind(revision)
        .fetch_optional(&mut **tx)
        .await?;
        if matches.is_none() {
            tx.commit().await?;
            return Ok(false);
        }
        sqlx::query(
            &self.sql("DELETE FROM notification_rule_channels WHERE owner=? AND rule_id=?"),
        )
        .bind(owner)
        .bind(id)
        .execute(&mut **tx)
        .await?;
        sqlx::query(&self.sql("DELETE FROM notification_rules WHERE owner=? AND id=?"))
            .bind(owner)
            .bind(id)
            .execute(&mut **tx)
            .await?;
        self.notification_audit(&mut tx, owner, "rule_delete", id, tunnel_pki::now())
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn store_rule_channels(
        &self,
        tx: &mut Transaction<'_, Any>,
        rule: &AlertRule,
    ) -> Result<()> {
        for id in &rule.channel_ids {
            let inserted = sqlx::query(&self.sql("INSERT INTO notification_rule_channels (owner,rule_id,channel_id) SELECT owner,?,id FROM notification_channels WHERE owner=? AND id=?"))
                .bind(&rule.id).bind(&rule.owner).bind(id).execute(&mut **tx).await.map_err(classify)?;
            ensure!(
                inserted.rows_affected() == 1,
                NotificationStoreError::Invalid
            );
        }
        Ok(())
    }

    async fn store_rule_policy(
        &self,
        tx: &mut Transaction<'_, Any>,
        rule: &AlertRule,
    ) -> Result<()> {
        sqlx::query(&self.sql("DELETE FROM notification_rule_policies WHERE rule_id=?"))
            .bind(&rule.id)
            .execute(&mut **tx)
            .await?;
        sqlx::query(
            &self.sql("INSERT INTO notification_rule_policies(rule_id,config) VALUES(?,?)"),
        )
        .bind(&rule.id)
        .bind(serde_json::to_string(&rule.policy)?)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    pub(super) async fn notification_audit(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        action: &str,
        subject: &str,
        at: i64,
    ) -> Result<()> {
        sqlx::query(&self.sql("INSERT INTO notification_audit (id,owner,action,subject,happened_at) VALUES(?,?,?,?,?)"))
            .bind(Uuid::new_v4().to_string()).bind(owner).bind(action).bind(subject).bind(at)
            .execute(&mut **tx).await?;
        Ok(())
    }
}

fn load_alert_rules(rows: Vec<AnyRow>) -> Result<Vec<AlertRule>> {
    let mut rules: Vec<AlertRule> = Vec::new();
    for row in rows {
        let id: String = row.try_get("id")?;
        if rules.last().is_none_or(|rule| rule.id != id) {
            rules.push(alert_rule(&row)?);
        }
        if let (Some(rule), Some(channel)) = (
            rules.last_mut(),
            row.try_get::<Option<String>, _>("channel_id")?,
        ) {
            rule.channel_ids.push(channel);
        }
    }
    Ok(rules)
}

pub(super) fn alert_rule(row: &AnyRow) -> Result<AlertRule> {
    Ok(AlertRule {
        id: row.try_get("id")?,
        owner: row.try_get("owner")?,
        name: row.try_get("name")?,
        event_type: row.try_get("event_type")?,
        severity: row.try_get("severity")?,
        resource: row.try_get("resource")?,
        channel_ids: Vec::new(),
        enabled: row.try_get("enabled")?,
        fire_after_secs: row.try_get("fire_after_secs")?,
        recover_after_secs: row.try_get("recover_after_secs")?,
        mute_until: row.try_get("mute_until")?,
        revision: row.try_get("revision")?,
        policy: optional_policy(row, "policy_config")?,
    })
}

fn validate_channel(row: &NotificationChannel) -> Result<()> {
    ensure!(
        Uuid::parse_str(&row.id).is_ok()
            && matches!(
                row.kind.as_str(),
                "dingtalk" | "wecom" | "feishu" | "webhook" | "email"
            )
            && valid_name(&row.name)
            && matches!(row.enabled, 0 | 1)
            && !row.sealed_config.is_empty()
            && row.sealed_config.len() <= 12_000,
        NotificationStoreError::Invalid
    );
    Ok(())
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
            && (1..=MAX_CHANNELS_PER_RULE).contains(&row.channel_ids.len())
            && row
                .channel_ids
                .iter()
                .all(|id| Uuid::parse_str(id).is_ok() && ids.insert(id)),
        NotificationStoreError::Invalid
    );
    Ok(())
}

pub(super) fn optional_policy(row: &AnyRow, column: &str) -> Result<RulePolicy> {
    if row.try_get_raw(column)?.is_null() {
        return Ok(RulePolicy::default());
    }
    Ok(serde_json::from_str(&crate::row::utf8(row, column)?)?)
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

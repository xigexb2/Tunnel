//! 按账号记录告警触发和恢复，独立于渠道投递与实例当前状态。

use super::{
    native::{query_for, text},
    *,
};
use uuid::Uuid;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS notification_alert_events (
    id VARCHAR(36) PRIMARY KEY, owner VARCHAR(40) NOT NULL, rule_id VARCHAR(36) NOT NULL,
    rule_name VARCHAR(120) NOT NULL, event_type VARCHAR(40) NOT NULL, resource VARCHAR(128) NOT NULL,
    severity VARCHAR(12) NOT NULL, status VARCHAR(12) NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL,
    occurred_at BIGINT NOT NULL, active_since BIGINT NOT NULL,
    UNIQUE(owner,occurred_at,id)
);
CREATE INDEX notification_alert_events_occurred_idx ON notification_alert_events(occurred_at,id);
"#;

const MAX_OWNER_EVENTS: i64 = 5_000;
const EVENT_FILTER: &str = "FROM notification_alert_events WHERE owner=? AND occurred_at>=?
    AND (?='' OR severity=?) AND (?='' OR status=?) AND (?='' OR rule_id=?)
    AND (?='' OR LOWER(rule_name) LIKE ? ESCAPE '!' OR LOWER(title) LIKE ? ESCAPE '!'
        OR LOWER(body) LIKE ? ESCAPE '!' OR LOWER(resource) LIKE ? ESCAPE '!'
        OR LOWER(event_type) LIKE ? ESCAPE '!' OR LOWER(status) LIKE ? ESCAPE '!'
        OR LOWER(severity) LIKE ? ESCAPE '!' OR LOWER(rule_id) LIKE ? ESCAPE '!'
        OR LOWER(id) LIKE ? ESCAPE '!'
        OR CASE severity WHEN 'info' THEN '提示' WHEN 'warning' THEN '警告' WHEN 'critical' THEN '严重' END LIKE ? ESCAPE '!'
        OR CASE status WHEN 'firing' THEN '已触发' WHEN 'resolved' THEN '已恢复' END LIKE ? ESCAPE '!')";

/// 记录告警生命周期中一次状态或处理结果的事件
#[derive(Serialize)]
pub struct AlertHistoryEvent {
    pub id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub event_type: String,
    pub resource: String,
    pub resource_name: Option<String>,
    pub severity: String,
    pub status: String,
    pub title: String,
    pub body: String,
    pub occurred_at: i64,
    pub active_since: i64,
    pub duration_secs: Option<i64>,
}

native_rows!(AlertHistoryEvent {
    id: text,
    rule_id: text,
    rule_name: text,
    event_type: text,
    resource: text,
    resource_name: derived,
    severity: text,
    status: text,
    title: text,
    body: text,
    occurred_at: integer,
    active_since: integer,
    duration_secs: integer,
});

/// 按范围和游标读取告警历史的筛选条件
pub struct AlertHistoryFilter<'a> {
    pub since: i64,
    pub severity: &'a str,
    pub status: &'a str,
    pub rule_id: &'a str,
    pub keyword: &'a str,
    pub page: i64,
    pub page_size: i64,
}

impl Database {
    /// 读取当前账号告警历史并应用筛选条件
    pub async fn alert_history(
        &self,
        owner: &str,
        filter: &AlertHistoryFilter<'_>,
    ) -> Result<(i64, Vec<AlertHistoryEvent>)> {
        let count = format!("SELECT COUNT(*) {EVENT_FILTER}");
        let keyword = filter.keyword.to_lowercase();
        let escaped = keyword
            .replace('!', "!!")
            .replace('%', "!%")
            .replace('_', "!_");
        let pattern = format!("%{escaped}%");
        let rows = format!(
            "SELECT id,rule_id,rule_name,event_type,resource,severity,status,title,body,
                    occurred_at,active_since,
                    CASE WHEN status='resolved' THEN occurred_at-active_since ELSE NULL END AS duration_secs
             {EVENT_FILTER} ORDER BY occurred_at DESC,id DESC LIMIT ? OFFSET ?"
        );
        let page_size = filter.page_size.clamp(1, 100);
        let offset = filter
            .page
            .saturating_sub(1)
            .max(0)
            .saturating_mul(page_size);
        let total = self
            .alert_history_count(owner, filter, &count, &pattern)
            .await?;
        if offset >= total {
            return Ok((total, Vec::new()));
        }
        let mut events: Vec<AlertHistoryEvent> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*self.adapt_sql(&rows)))
                .bind(owner)
                .bind(filter.since)
                .bind(filter.severity)
                .bind(filter.severity)
                .bind(filter.status)
                .bind(filter.status)
                .bind(filter.rule_id)
                .bind(filter.rule_id)
                .bind(filter.keyword)
                .bind(&pattern)
                .bind(&pattern)
                .bind(&pattern)
                .bind(&pattern)
                .bind(&pattern)
                .bind(&pattern)
                .bind(&pattern)
                .bind(&pattern)
                .bind(&pattern)
                .bind(&pattern)
                .bind(&pattern)
                .bind(page_size)
                .bind(offset)
                .fetch_all(pool)
                .await?
        });
        let names = self
            .notification_names(
                owner,
                events
                    .iter()
                    .map(|event| (event.event_type.as_str(), event.resource.as_str())),
            )
            .await?;
        for event in &mut events {
            event.resource_name = Some(names.get(&event.event_type, &event.resource));
        }
        Ok((total, events))
    }

    async fn alert_history_count(
        &self,
        owner: &str,
        filter: &AlertHistoryFilter<'_>,
        query: &str,
        pattern: &str,
    ) -> Result<i64> {
        Ok(native_read!(self, pool, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(&*self.adapt_sql(query)))
                .bind(owner)
                .bind(filter.since)
                .bind(filter.severity)
                .bind(filter.severity)
                .bind(filter.status)
                .bind(filter.status)
                .bind(filter.rule_id)
                .bind(filter.rule_id)
                .bind(filter.keyword)
                .bind(pattern)
                .bind(pattern)
                .bind(pattern)
                .bind(pattern)
                .bind(pattern)
                .bind(pattern)
                .bind(pattern)
                .bind(pattern)
                .bind(pattern)
                .bind(pattern)
                .bind(pattern)
                .fetch_one(pool)
                .await?
        }))
    }

    /// 在调用方事务中登记告警历史事件
    pub(super) async fn record_alert_history(
        &self,
        tx: &mut NativeTransaction,
        rule: &AlertRule,
        observation: &AlertObservation,
        status: &str,
        active_since: i64,
    ) -> Result<()> {
        let id = Uuid::new_v4().to_string();
        // 观察事务已持有通知写锁。超过账号容量时回收最早的记录。
        let oldest: Option<String> = native_transaction!(tx, connection, {
            let query = match self.backend {
                Backend::Mysql => {
                    "SELECT id FROM notification_alert_events WHERE owner=? ORDER BY occurred_at DESC,id DESC LIMIT 1 OFFSET ? FOR UPDATE"
                }
                _ => {
                    "SELECT id FROM notification_alert_events WHERE owner=? ORDER BY occurred_at DESC,id DESC LIMIT 1 OFFSET ?"
                }
            };
            query_for(&mut *connection, &self.sql(query))
                .bind(&rule.owner)
                .bind(MAX_OWNER_EVENTS - 1)
                .try_map(|row| text(&row, "id"))
                .fetch_optional(connection)
                .await?
        });
        if let Some(oldest) = oldest {
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(
                    self.sql("DELETE FROM notification_alert_events WHERE id=?"),
                ))
                .bind(oldest)
                .execute(connection)
                .await?;
            });
        }
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO notification_alert_events
                 (id,owner,rule_id,rule_name,event_type,resource,severity,status,title,body,occurred_at,active_since)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            )))
            .bind(id).bind(&rule.owner).bind(&rule.id).bind(&rule.name).bind(&rule.event_type)
            .bind(&observation.resource).bind(&rule.severity).bind(status)
            .bind(&observation.title).bind(&observation.body).bind(observation.at)
            .bind(active_since).execute(connection).await?;
        });
        Ok(())
    }
}

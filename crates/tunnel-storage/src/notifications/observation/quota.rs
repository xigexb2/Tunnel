//! 按规则查询仍在使用的映射配额与需要恢复的告警。

use super::AlertRule;
use crate::Database;
use crate::{notifications::native::native_rows, repository::native_read};
use anyhow::Result;

pub struct QuotaObservation {
    pub path: String,
    pub enabled: i64,
    pub status: String,
    pub ingress_limit: i64,
    pub ingress_reserved: i64,
    pub egress_limit: i64,
    pub egress_reserved: i64,
}

native_rows!(QuotaObservation {
    path: text,
    enabled: integer,
    status: text,
    ingress_limit: integer,
    ingress_reserved: integer,
    egress_limit: integer,
    egress_reserved: integer,
});

impl Database {
    /// 游标覆盖配额配置和未恢复告警，停用或删除映射后也能清理告警状态。
    pub async fn notification_route_quotas(
        &self,
        rule: &AlertRule,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<QuotaObservation>> {
        let exact = rule.resource.as_deref().unwrap_or("");
        let after = after.unwrap_or("");
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
            "SELECT candidates.path,
                COALESCE(n.enabled,a.enabled,0) AS enabled,
                COALESCE(alert.status,'') AS status,
                COALESCE(q.ingress_limit,-1) AS ingress_limit,
                COALESCE(q.ingress_reserved,0) AS ingress_reserved,
                COALESCE(q.egress_limit,-1) AS egress_limit,
                COALESCE(q.egress_reserved,0) AS egress_reserved
             FROM (
                SELECT path FROM route_quotas WHERE owner=? AND path>? AND (?='' OR path=?)
                   AND (ingress_limit>=0 OR egress_limit>=0)
                UNION
                SELECT resource FROM notification_alerts
                WHERE owner=? AND rule_id=? AND status<>'resolved' AND resource>? AND (?='' OR resource=?)
             ) candidates
             LEFT JOIN route_quotas q ON q.owner=? AND q.path=candidates.path
             LEFT JOIN native_routes n ON n.owner=? AND n.path=candidates.path
             LEFT JOIN account_routes a ON a.owner=? AND a.path=candidates.path
             LEFT JOIN notification_alerts alert ON alert.rule_id=? AND alert.resource=candidates.path
             ORDER BY candidates.path LIMIT ?",
        )))
        .bind(&rule.owner)
        .bind(after)
        .bind(exact)
        .bind(exact)
        .bind(&rule.owner)
        .bind(&rule.id)
        .bind(after)
        .bind(exact)
        .bind(exact)
        .bind(&rule.owner)
        .bind(&rule.owner)
        .bind(&rule.owner)
        .bind(&rule.id)
        .bind(limit.clamp(1, 100))
        .fetch_all(pool)
        .await?
        }))
    }
}

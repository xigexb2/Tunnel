//! 告警采样的有界规则和资源查询

use super::{
    AlertRule, RulePolicy,
    catalog::AlertRuleRow,
    native::{query_for, text},
};
use crate::{Database, Device, repository::native_read};
use anyhow::Result;
use sqlx::{FromRow, Row};

mod quota;
pub use quota::QuotaObservation;

impl Database {
    /// 已失效的探测配置也要进入一轮采样，以结束旧告警。
    pub async fn notification_native_health_routes(
        &self,
        rule: &AlertRule,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<(String, i64)>> {
        let exact = rule.resource.as_deref().unwrap_or("");
        let after = after.unwrap_or("");
        Ok(native_read!(self, pool, {
            query_for(pool, &self.sql(
            "SELECT candidates.path, COALESCE(routes.enabled,0)
             FROM (
                 SELECT path FROM native_route_health WHERE owner=? AND path>? AND (?='' OR path=?)
                 UNION
                 SELECT resource FROM notification_alerts
                 WHERE owner=? AND rule_id=? AND status<>'resolved' AND resource>? AND (?='' OR resource=?)
             ) candidates
             LEFT JOIN native_route_health health ON health.owner=? AND health.path=candidates.path
             LEFT JOIN native_routes routes ON routes.owner=health.owner AND routes.path=health.path
             ORDER BY candidates.path LIMIT ?",
        ))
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
        .bind(limit.clamp(1, 100))
        .try_map(|row| Ok((text(&row, 0)?, row.try_get(1)?)))
        .fetch_all(pool)
        .await?
        }))
    }

    pub async fn notification_rules_for_kind(
        &self,
        event_type: &str,
        after_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<AlertRule>> {
        // 采样只需规则条件，实际渠道关系在告警变更的事务内查询。
        let rows = native_read!(self, pool, {
            query_for(pool, &self.sql(
            "SELECT r.*,p.config AS policy_config FROM notification_rules r
             LEFT JOIN notification_rule_policies p ON p.rule_id=r.id
             JOIN accounts a ON a.username=r.owner LEFT JOIN account_access_state s ON s.owner=r.owner
             WHERE r.event_type=? AND r.id>? AND r.enabled=1
               AND a.must_change=0 AND COALESCE(s.enabled,1)=1 AND (a.role='admin' OR (?=0 AND a.role IN ('maintainer','operator')))
             ORDER BY r.id LIMIT ?",
        ))
        .bind(event_type)
        .bind(after_id.unwrap_or(""))
        .bind(i64::from(RulePolicy::is_admin_event(event_type)))
        .bind(limit.clamp(1,100))
        .try_map(|row| AlertRuleRow::from_row(&row))
        .fetch_all(pool)
        .await?
        });
        rows.into_iter().map(TryInto::try_into).collect()
    }

    pub async fn notification_devices(
        &self,
        owner: &str,
        exact: Option<&str>,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<Device>> {
        let exact = exact.unwrap_or("");
        Ok(native_read!(self, pool, {
            query_for(
                pool,
                &self.sql(
                    "SELECT d.* FROM devices d JOIN device_owners o ON o.device=d.id
             WHERE o.owner=? AND d.id>? AND (?='' OR d.id=?) ORDER BY d.id LIMIT ?",
                ),
            )
            .bind(owner)
            .bind(after.unwrap_or(""))
            .bind(exact)
            .bind(exact)
            .bind(limit.clamp(1, 500))
            .try_map(|row| {
                Ok(Device {
                    id: text(&row, "id")?,
                    label: text(&row, "label")?,
                    role: text(&row, "role")?,
                    rotate: row.try_get("rotate")?,
                })
            })
            .fetch_all(pool)
            .await?
        }))
    }

    /// 只采样启用的原生监听与待解除告警，确保停用和删除也能结束告警
    pub async fn notification_native_routes(
        &self,
        rule: &AlertRule,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<(String, i64)>> {
        let exact = rule.resource.as_deref().unwrap_or("");
        let after = after.unwrap_or("");
        Ok(native_read!(self, pool, {
            query_for(pool, &self.sql(
            "SELECT candidates.path, COALESCE(routes.enabled, 0)
             FROM (
                SELECT path FROM native_routes WHERE owner=? AND enabled=1 AND path>? AND (?='' OR path=?)
                UNION
                SELECT resource FROM notification_alerts
                WHERE owner=? AND rule_id=? AND status<>'resolved' AND resource>? AND (?='' OR resource=?)
             ) candidates
             LEFT JOIN native_routes routes ON routes.owner=? AND routes.path=candidates.path
             ORDER BY candidates.path LIMIT ?",
        ))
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
        .bind(limit.clamp(1, 100))
        .try_map(|row| Ok((text(&row, 0)?, row.try_get(1)?)))
        .fetch_all(pool)
        .await?
        }))
    }

    /// 已停用或删除的 XTCP 映射仍可结束告警，不再观察其历史直连状态。
    pub async fn notification_xtcp_routes(
        &self,
        rule: &AlertRule,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<(String, i64)>> {
        let exact = rule.resource.as_deref().unwrap_or("");
        let after = after.unwrap_or("");
        Ok(native_read!(self, pool, {
            query_for(pool, &self.sql(
            "SELECT candidates.path, COALESCE(routes.enabled, 0)
             FROM (
                SELECT path FROM account_routes WHERE owner=? AND kind='xtcp' AND enabled=1
                    AND path>? AND (?='' OR path=?)
                UNION
                SELECT resource FROM notification_alerts
                WHERE owner=? AND rule_id=? AND status<>'resolved' AND resource>? AND (?='' OR resource=?)
             ) candidates
             LEFT JOIN account_routes routes ON routes.owner=? AND routes.path=candidates.path AND routes.kind='xtcp'
             ORDER BY candidates.path LIMIT ?",
        ))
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
        .bind(limit.clamp(1, 100))
        .try_map(|row| Ok((text(&row, 0)?, row.try_get(1)?)))
        .fetch_all(pool)
        .await?
        }))
    }

    pub async fn notification_certificate_expiry(
        &self,
        owner: &str,
        device: &str,
    ) -> Result<Option<i64>> {
        Ok(native_read!(self, pool, {sqlx::query_scalar(&self.sql(
            "SELECT COALESCE(i.expires_at, (SELECT MAX(c.expires) FROM certificates c WHERE c.device=o.device))
             FROM device_owners o LEFT JOIN device_identities i ON i.device=o.device
             WHERE o.owner=? AND o.device=?",
        ))
        .bind(owner)
        .bind(device)
        .fetch_optional(pool)
        .await?})
        .flatten())
    }
}

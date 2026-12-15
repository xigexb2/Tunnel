//! 对目标探测配置及未解除告警一同分页，停用、取消检查或删除后仍能解除告警。

use super::{AlertRule, Database, Result, native_read, query_for, text};
use crate::{PublicHealthCheck, PublicRoute};
use sqlx::{FromRow, Row};

/// 目标顺序与运行中的健康快照相同，首项为主目标。
pub struct NativeHealthRoute {
    pub path: String,
    pub enabled: bool,
    pub protocol: Option<String>,
    pub check: Option<PublicHealthCheck>,
    pub targets: Vec<String>,
}

type NativeRow = (
    String,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<String>,
);

impl Database {
    /// 先限制路由数量，再关联额外目标，确保分页不会拆散同一路由的成员。
    pub async fn notification_native_health_routes(
        &self,
        rule: &AlertRule,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<NativeHealthRoute>> {
        let exact = rule.resource.as_deref().unwrap_or("");
        let after = after.unwrap_or("");
        let statement = self.sql(
            "SELECT c.path,r.kind,r.target,r.enabled,h.config,b.target
             FROM (
               SELECT path FROM native_route_health WHERE owner=? AND path>? AND (?='' OR path=?)
               UNION
               SELECT resource FROM notification_alerts
               WHERE owner=? AND rule_id=? AND status<>'resolved' AND resource>? AND (?='' OR resource=?)
               ORDER BY path LIMIT ?
             ) c
             LEFT JOIN native_routes r ON r.owner=? AND r.path=c.path
             LEFT JOIN native_route_health h ON h.owner=r.owner AND h.path=r.path
             LEFT JOIN native_route_backends b ON b.owner=r.owner AND b.path=r.path
             ORDER BY c.path,b.member_order",
        );
        let rows: Vec<NativeRow> = native_read!(self, pool, {
            query_for(pool, &statement)
                .bind(&rule.owner)
                .bind(after)
                .bind(exact)
                .bind(exact)
                .bind(&rule.owner)
                .bind(&rule.id)
                .bind(after)
                .bind(exact)
                .bind(exact)
                .bind(limit.clamp(1, 100))
                .bind(&rule.owner)
                .try_map(|row| {
                    Ok((
                        text(&row, 0)?,
                        text(&row, 1)?,
                        text(&row, 2)?,
                        row.try_get(3)?,
                        text(&row, 4)?,
                        text(&row, 5)?,
                    ))
                })
                .fetch_all(pool)
                .await?
        });
        let mut result: Vec<NativeHealthRoute> = Vec::new();
        for (path, protocol, target, enabled, check, extra) in rows {
            if result.last().is_none_or(|r| r.path != path) {
                result.push(NativeHealthRoute {
                    path,
                    protocol,
                    enabled: enabled == Some(1),
                    check: check.as_deref().map(serde_json::from_str).transpose()?,
                    targets: target.into_iter().collect(),
                });
            }
            if let (Some(route), Some(target)) = (result.last_mut(), extra) {
                route.targets.push(target);
            }
        }
        Ok(result)
    }

    /// 未配置探测的路由仅在内存中跳过。读取完整配置以保留 WS 转换及多目标顺序。
    pub async fn notification_public_health_routes(
        &self,
        rule: &AlertRule,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<(String, Option<PublicRoute>, bool)>> {
        let exact = rule.resource.as_deref().unwrap_or("");
        let after = after.unwrap_or("");
        let statement = self.sql(
            "SELECT c.resource,r.id,r.owner,r.revision,r.settings,r.password_hash,a.revision AS alert_revision
             FROM (
               SELECT id AS resource FROM public_routes WHERE owner=? AND id>? AND (?='' OR id=?)
               UNION
               SELECT resource FROM notification_alerts
               WHERE owner=? AND rule_id=? AND status<>'resolved' AND resource>? AND (?='' OR resource=?)
               ORDER BY resource LIMIT ?
             ) c
             LEFT JOIN public_routes r ON r.owner=? AND r.id=c.resource
             LEFT JOIN notification_alerts a ON a.owner=? AND a.rule_id=? AND a.resource=c.resource AND a.status<>'resolved'
             ORDER BY c.resource",
        );
        Ok(native_read!(self, pool, {
            query_for(pool, &statement)
                .bind(&rule.owner)
                .bind(after)
                .bind(exact)
                .bind(exact)
                .bind(&rule.owner)
                .bind(&rule.id)
                .bind(after)
                .bind(exact)
                .bind(exact)
                .bind(limit.clamp(1, 100))
                .bind(&rule.owner)
                .bind(&rule.owner)
                .bind(&rule.id)
                .try_map(|row| {
                    let route = row
                        .try_get::<Option<i64>, _>("revision")?
                        .map(|_| PublicRoute::from_row(&row))
                        .transpose()?;
                    Ok((
                        text(&row, 0)?,
                        route,
                        row.try_get::<Option<i64>, _>("alert_revision")?.is_some(),
                    ))
                })
                .fetch_all(pool)
                .await?
        }))
    }
}

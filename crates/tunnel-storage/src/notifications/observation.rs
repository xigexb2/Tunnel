//! 告警采样的有界规则、设备和证书查询

use super::{AlertRule, catalog::alert_rule};
use crate::{Database, Device};
use anyhow::Result;

impl Database {
    pub async fn notification_rules_for_kind(
        &self,
        event_type: &str,
        after_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<AlertRule>> {
        // 采样只需规则条件，实际渠道关系在告警变更的事务内查询。
        let rows = sqlx::query(&self.sql(
            "SELECT * FROM notification_rules WHERE event_type=? AND id>? AND enabled=1 ORDER BY id LIMIT ?",
        ))
        .bind(event_type)
        .bind(after_id.unwrap_or(""))
        .bind(limit.clamp(1,100))
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(alert_rule).collect()
    }

    pub async fn notification_devices(
        &self,
        owner: &str,
        exact: Option<&str>,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<Device>> {
        let exact = exact.unwrap_or("");
        Ok(sqlx::query_as(&self.sql(
            "SELECT d.* FROM devices d JOIN device_owners o ON o.device=d.id
             WHERE o.owner=? AND d.id>? AND (?='' OR d.id=?) ORDER BY d.id LIMIT ?",
        ))
        .bind(owner)
        .bind(after.unwrap_or(""))
        .bind(exact)
        .bind(exact)
        .bind(limit.clamp(1, 500))
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn notification_certificate_expiry(
        &self,
        owner: &str,
        device: &str,
    ) -> Result<Option<i64>> {
        Ok(sqlx::query_scalar(&self.sql(
            "SELECT COALESCE(i.expires_at, (SELECT MAX(c.expires) FROM certificates c WHERE c.device=o.device))
             FROM device_owners o LEFT JOIN device_identities i ON i.device=o.device
             WHERE o.owner=? AND o.device=?",
        ))
        .bind(owner)
        .bind(device)
        .fetch_optional(&self.pool)
        .await?
        .flatten())
    }
}

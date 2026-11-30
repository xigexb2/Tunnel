//! 数据库健康探针与当前有权使用的运维通知配置

use crate::Database;
use anyhow::Result;

impl Database {
    pub async fn probe_notifications_database(&self) -> Result<()> {
        sqlx::query("SELECT 1").fetch_one(self.read_pool()).await?;
        Ok(())
    }

    pub async fn notification_is_security_admin(&self, owner: &str) -> Result<bool> {
        Ok(sqlx::query_scalar::<_, String>(&self.sql(
            "SELECT a.username FROM accounts a LEFT JOIN account_access_state s ON s.owner=a.username
             WHERE a.username=? AND a.role='admin' AND a.must_change=0 AND COALESCE(s.enabled,1)=1",
        ))
        .bind(owner)
        .fetch_optional(self.read_pool())
        .await?
        .is_some())
    }
}

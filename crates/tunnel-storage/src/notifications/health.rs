//! 数据库健康探针与当前有权使用的运维通知配置

use crate::Database;
use anyhow::Result;

impl Database {
    pub async fn probe_notifications_database(&self) -> Result<()> {
        sqlx::query("SELECT 1").fetch_one(&self.pool).await?;
        Ok(())
    }

    pub async fn notification_is_security_admin(&self, owner: &str) -> Result<bool> {
        Ok(sqlx::query_scalar::<_, String>(&self.sql(
            "SELECT username FROM accounts WHERE username=? AND role='admin' AND must_change=0",
        ))
        .bind(owner)
        .fetch_optional(&self.pool)
        .await?
        .is_some())
    }
}

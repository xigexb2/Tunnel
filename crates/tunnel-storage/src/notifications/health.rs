//! 数据库健康探针与当前有权使用的运维通知配置

use crate::{Database, repository::native_read};
use anyhow::Result;

impl Database {
    pub async fn probe_notifications_database(&self) -> Result<()> {
        native_read!(self, pool, {
            sqlx::query("SELECT 1").fetch_one(pool).await?;
        });
        Ok(())
    }

    pub async fn notification_is_security_admin(&self, owner: &str) -> Result<bool> {
        Ok(native_read!(self, pool, {sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(self.sql(
                "SELECT a.must_change FROM accounts a LEFT JOIN account_access_state s ON s.owner=a.username
             WHERE a.username=? AND a.role='admin' AND a.must_change=0 AND COALESCE(s.enabled,1)=1",
        )))
        .bind(owner)
        .fetch_optional(pool)
        .await?})
        .is_some())
    }
}

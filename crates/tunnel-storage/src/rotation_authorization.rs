//! 持久化已消费的认证器时段，阻止重启或主备接管后的重放。

use crate::{Backend, Database};
use anyhow::Result;

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS rotation_verification (
    credential_id VARCHAR(43) PRIMARY KEY, last_step BIGINT NOT NULL
)";

impl Database {
    /// 同一验证密钥只能消费严格递增的时段。数据库只保存密钥摘要和时段。
    pub async fn consume_rotation_verification(
        &self,
        credential_id: &str,
        step: i64,
    ) -> Result<bool> {
        let mut tx = self.begin_write().await?;
        let init = match self.backend {
            Backend::Mysql => {
                "INSERT INTO rotation_verification(credential_id,last_step) VALUES(?,-1) \
                 ON DUPLICATE KEY UPDATE last_step=last_step"
            }
            Backend::Sqlite | Backend::Postgres => {
                "INSERT INTO rotation_verification(credential_id,last_step) VALUES(?,-1) \
                 ON CONFLICT(credential_id) DO NOTHING"
            }
        };
        sqlx::query(&self.sql(init))
            .bind(credential_id)
            .execute(&mut **tx)
            .await?;
        let affected = sqlx::query(&self.sql(
            "UPDATE rotation_verification SET last_step=? WHERE credential_id=? AND last_step<?",
        ))
        .bind(step)
        .bind(credential_id)
        .bind(step)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(affected == 1)
    }
}

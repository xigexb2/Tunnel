//! 将首次部署的材料目录及指纹绑定到唯一数据库实例

use crate::Database;
use anyhow::{Context, Result, ensure};
use sqlx::{FromRow, Row};

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS managed_bootstrap (
    id BIGINT PRIMARY KEY CHECK(id=1),
    installation_id VARCHAR(64) NOT NULL,
    database_nonce VARCHAR(64) NOT NULL,
    material_digest VARCHAR(64)
);
"#;

/// 指纹为空时，持有相同实例标识的部署可以继续初始化
#[derive(FromRow)]
pub struct BootstrapBinding {
    pub installation_id: String,
    pub database_nonce: String,
    pub material_digest: Option<String>,
}

impl Database {
    pub async fn bootstrap_binding(&self) -> Result<Option<BootstrapBinding>> {
        Ok(sqlx::query_as(
            "SELECT installation_id,database_nonce,material_digest FROM managed_bootstrap WHERE id=1",
        )
        .fetch_optional(self.read_pool())
        .await?)
    }

    /// 每个数据库只允许一个首次部署来源；唯一键处理不同卷并发竞争
    pub async fn reserve_bootstrap(&self, installation_id: &str) -> Result<BootstrapBinding> {
        if let Some(binding) = self.bootstrap_binding().await? {
            return binding.verify_installation(installation_id);
        }
        let inserted =
            sqlx::query(&self.sql(
                "INSERT INTO managed_bootstrap(id,installation_id,database_nonce) VALUES(1,?,?)",
            ))
            .bind(installation_id)
            .bind(tunnel_pki::random_secret())
            .execute(&mut *self.write_connection().await?)
            .await;
        if let Err(error) = inserted
            && !error
                .as_database_error()
                .is_some_and(|error| error.is_unique_violation())
        {
            return Err(error.into());
        }
        self.bootstrap_binding()
            .await?
            .context("数据库初始化登记丢失")?
            .verify_installation(installation_id)
    }

    /// 发布后只校验指纹，任何其他目录都无法替换已登记代次
    pub async fn finish_bootstrap(&self, installation_id: &str, digest: &str) -> Result<()> {
        sqlx::query(&self.sql(
            "UPDATE managed_bootstrap SET material_digest=? WHERE id=1 AND installation_id=? AND material_digest IS NULL",
        ))
        .bind(digest)
        .bind(installation_id)
        .execute(&mut *self.write_connection().await?)
        .await?;
        let binding = self
            .bootstrap_binding()
            .await?
            .context("数据库初始化登记丢失")?;
        ensure!(
            binding.installation_id == installation_id
                && binding.material_digest.as_deref() == Some(digest),
            "托管安全材料与数据库登记不一致，请恢复同一代次"
        );
        Ok(())
    }

    /// 旧数据库已有签发历史或加密配置时，继续使用其外部材料
    pub async fn has_external_security_state(&self) -> Result<bool> {
        let row = sqlx::query(
            "SELECT CASE WHEN EXISTS(SELECT 1 FROM devices) OR EXISTS(SELECT 1 FROM notification_channels) THEN 1 ELSE 0 END",
        )
        .fetch_one(self.read_pool())
        .await?;
        Ok(row.try_get::<i64, _>(0)? != 0)
    }
}

impl BootstrapBinding {
    fn verify_installation(self, expected: &str) -> Result<Self> {
        ensure!(
            self.installation_id == expected,
            "数据库已关联其他部署材料，请使用原数据卷和配置"
        );
        Ok(self)
    }
}

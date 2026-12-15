//! 持久化全局签发机构。未显式设置时沿用内置机构，首次保存才建立记录。

use super::AcmeAuthority;
use crate::{
    Database,
    repository::{native_read, native_transaction},
};
use anyhow::{Context, Result, ensure};
use sqlx::Row;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS acme_settings (
    id BIGINT NOT NULL PRIMARY KEY CHECK(id=1),
    revision BIGINT NOT NULL CHECK(revision>0),
    authority TEXT NOT NULL, sealed_eab TEXT NOT NULL
);
"#;

/// 全局机构及对应的密文。管理接口必须显式构造响应，避免序列化凭据。
#[derive(Default)]
pub struct AcmeSettings {
    pub revision: Option<i64>,
    pub authority: AcmeAuthority,
    pub sealed_eab: String,
}

impl AcmeSettings {
    fn validate(&self) -> Result<()> {
        self.authority.validate()?;
        ensure!(
            self.revision.is_none_or(|revision| revision > 0),
            "全局签发机构版本无效"
        );
        ensure!(self.sealed_eab.len() <= 4096, "全局 EAB 密文过长");
        ensure!(
            !self.authority.requires_eab() || !self.sealed_eab.is_empty(),
            "该签发机构需要 EAB"
        );
        ensure!(
            !matches!(
                self.authority.issuer.as_str(),
                "letsencrypt" | "letsencrypt_staging"
            ) || self.sealed_eab.is_empty(),
            "该签发机构不支持 EAB"
        );
        Ok(())
    }
}

impl Database {
    /// 在同一条查询中取得机构及凭据，避免并发变更时混用两个版本。
    pub async fn acme_settings(&self) -> Result<AcmeSettings> {
        let sql = "SELECT revision,authority,sealed_eab FROM acme_settings WHERE id=1";
        let settings = native_read!(self, pool, {
            let Some(row) = sqlx::query(sql).fetch_optional(pool).await? else {
                return Ok(AcmeSettings::default());
            };
            let json: String = row.try_get_unchecked("authority")?;
            AcmeSettings {
                revision: Some(row.try_get("revision")?),
                authority: serde_json::from_str(&json).context("全局签发机构格式无效")?,
                sealed_eab: row.try_get_unchecked("sealed_eab")?,
            }
        });
        settings.validate()?;
        Ok(settings)
    }

    /// 使用唯一主键和版本条件处理首次创建及并发修改。版本冲突返回空值。
    pub async fn save_acme_settings(
        &self,
        mut settings: AcmeSettings,
    ) -> Result<Option<AcmeSettings>> {
        settings.validate()?;
        let next = settings
            .revision
            .unwrap_or_default()
            .checked_add(1)
            .context("全局签发机构版本已耗尽")?;
        let authority = serde_json::to_string(&settings.authority)?;
        let mut tx = self.begin_native_write().await?;
        let saved = native_transaction!(&mut tx, connection, {
            if let Some(expected) = settings.revision {
                let update = self.sql(
                    "UPDATE acme_settings SET revision=?,authority=?,sealed_eab=?
                     WHERE id=1 AND revision=?",
                );
                sqlx::query(sqlx::AssertSqlSafe(&*update))
                    .bind(next)
                    .bind(&authority)
                    .bind(&settings.sealed_eab)
                    .bind(expected)
                    .execute(connection)
                    .await?
                    .rows_affected()
                    == 1
            } else {
                let insert = self.sql(
                    "INSERT INTO acme_settings(id,revision,authority,sealed_eab) VALUES(1,?,?,?)",
                );
                match sqlx::query(sqlx::AssertSqlSafe(&*insert))
                    .bind(next)
                    .bind(&authority)
                    .bind(&settings.sealed_eab)
                    .execute(connection)
                    .await
                {
                    Ok(_) => true,
                    Err(sqlx::Error::Database(error)) if error.is_unique_violation() => false,
                    Err(error) => return Err(error.into()),
                }
            }
        });
        if !saved {
            return Ok(None);
        }
        tx.commit().await?;
        settings.revision = Some(next);
        Ok(Some(settings))
    }
}

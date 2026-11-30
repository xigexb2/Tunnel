//! 登录账号、管理员初始化和账号列表。

pub(crate) mod access;
pub use access::{AccessChange, AccountAccessUpdate, DeviceAccess, DeviceAccessUpdate};

use crate::{Database, row};
use anyhow::Result;
use serde::Serialize;
use sqlx::{FromRow, Row, any::AnyRow};

#[derive(Serialize)]
pub struct Account {
    pub username: String,
    pub role: String,
    pub must_change: bool,
    pub enabled: bool,
    #[serde(serialize_with = "access::serialize_revision")]
    pub revision: i64,
    #[serde(skip)]
    pub password: String,
}

impl FromRow<'_, AnyRow> for Account {
    fn from_row(row: &AnyRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            username: row.try_get("username")?,
            role: row.try_get("role")?,
            must_change: row.try_get::<i64, _>("must_change")? != 0,
            enabled: row.try_get::<i64, _>("access_enabled")? != 0,
            revision: row.try_get("access_revision")?,
            password: row::utf8(row, "password")?,
        })
    }
}

impl Database {
    pub async fn account(&self, username: &str) -> Result<Option<Account>> {
        Ok(
            sqlx::query_as(
                &self.sql("SELECT a.*,COALESCE(s.enabled,1) AS access_enabled,COALESCE(s.revision,0) AS access_revision \
                    FROM accounts a LEFT JOIN account_access_state s ON s.owner=a.username \
                    WHERE a.username=? AND a.role<>'project'"),
            )
            .bind(username)
            .fetch_optional(self.read_pool())
            .await?,
        )
    }

    pub async fn accounts(&self) -> Result<Vec<Account>> {
        Ok(sqlx::query_as(
            "SELECT a.*,COALESCE(s.enabled,1) AS access_enabled,COALESCE(s.revision,0) AS access_revision \
             FROM accounts a LEFT JOIN account_access_state s ON s.owner=a.username \
             WHERE a.role<>'project' ORDER BY a.username LIMIT 500",
        )
        .fetch_all(self.read_pool())
        .await?)
    }

    pub async fn create_account(
        &self,
        username: &str,
        role: &str,
        password: &str,
        must_change: bool,
    ) -> Result<()> {
        sqlx::query(
            &self.sql("INSERT INTO accounts(username,role,password,must_change) VALUES(?,?,?,?)"),
        )
        .bind(username)
        .bind(role)
        .bind(password)
        .bind(i64::from(must_change))
        .execute(&mut *self.write_connection().await?)
        .await?;
        Ok(())
    }

    async fn legacy_admin_password(&self) -> Result<Option<String>> {
        let legacy = sqlx::query("SELECT password FROM admin WHERE id=1")
            .fetch_optional(self.read_pool())
            .await?;
        Ok(legacy.as_ref().map(|row| row::utf8(row, 0)).transpose()?)
    }

    /// 既有密码始终保留，只有首次且无法导入旧密码时才读取管理员密码输入
    pub async fn needs_admin_password(&self) -> Result<bool> {
        Ok(self.account("admin").await?.is_none() && self.legacy_admin_password().await?.is_none())
    }

    /// 把单管理员时代的密码和资产迁入 admin 的独立空间
    pub async fn bootstrap_admin(&self, initial_hash: Option<&str>) -> Result<()> {
        if self.account("admin").await?.is_none() {
            let legacy = self.legacy_admin_password().await?;
            let password = legacy
                .as_deref()
                .or(initial_hash)
                .ok_or_else(|| anyhow::anyhow!("首次启动需要初始管理员密码"))?;
            if let Err(error) = self.create_account("admin", "admin", password, false).await
                && !error
                    .downcast_ref::<sqlx::Error>()
                    .and_then(sqlx::Error::as_database_error)
                    .is_some_and(|error| error.is_unique_violation())
            {
                return Err(error);
            }
        }
        sqlx::query("INSERT INTO device_owners(device,owner) SELECT id,'admin' FROM devices d WHERE NOT EXISTS(SELECT 1 FROM device_owners o WHERE o.device=d.id)")
            .execute(&mut *self.write_connection().await?)
            .await?;
        sqlx::query("INSERT INTO account_routes(owner,path,label,kind,provider,visitor,target,enabled) SELECT 'admin',m.path,m.label,m.kind,m.provider,m.visitor,m.target,m.enabled FROM mappings m WHERE NOT EXISTS(SELECT 1 FROM account_routes a WHERE a.owner='admin' AND a.path=m.path)")
            .execute(&mut *self.write_connection().await?)
            .await?;
        Ok(())
    }
}

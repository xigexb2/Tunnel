//! 登录账号、管理员初始化和账号列表。

pub(crate) mod access;
pub mod target_presets;
pub use access::{
    AccessChange, AccountAccessUpdate, DeviceAccess, DeviceAccessUpdate, DeviceDeletion,
};

use crate::{Database, repository::native_transaction};
use anyhow::Result;
use serde::Serialize;

pub(crate) const ACCESS_AUDIT: &str = "INSERT INTO operation_audit( \
    happened_at,id,category,owner,subject,source_addr,action,reason,generation,protocol_version) \
    VALUES(?,?,'operation',?,?,'',?,'success','','')";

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

impl Database {
    pub async fn account(&self, username: &str) -> Result<Option<Account>> {
        self.repository.account(self, username).await
    }

    pub async fn accounts(&self) -> Result<Vec<Account>> {
        self.repository.accounts().await
    }

    pub async fn create_account(
        &self,
        username: &str,
        role: &str,
        password: &str,
        must_change: bool,
    ) -> Result<()> {
        self.create_account_in_workspace(username, role, password, must_change, true)
            .await
    }

    async fn create_account_in_workspace(
        &self,
        username: &str,
        role: &str,
        password: &str,
        must_change: bool,
        seed_ports: bool,
    ) -> Result<()> {
        let mut transaction = self.begin_native_write().await?;
        native_transaction!(&mut transaction, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO accounts(username,role,password,must_change) VALUES(?,?,?,?)",
            )))
            .bind(username)
            .bind(role)
            .bind(password)
            .bind(i64::from(must_change))
            .execute(connection)
            .await?;
        });
        if seed_ports {
            self.seed_target_presets(&mut transaction, username).await?;
        }
        transaction.commit().await?;
        Ok(())
    }

    async fn legacy_admin_password(&self) -> Result<Option<String>> {
        self.repository.legacy_admin_password().await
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
            if let Err(error) = self
                .create_account_in_workspace("admin", "admin", password, false, legacy.is_none())
                .await
                && !error
                    .downcast_ref::<sqlx::Error>()
                    .and_then(sqlx::Error::as_database_error)
                    .is_some_and(|error| error.is_unique_violation())
            {
                return Err(error);
            }
        }
        self.repository.import_admin_assets(self).await
    }
}

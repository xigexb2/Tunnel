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

/// 认证账号和权限修订，密码哈希仅供服务端校验并从序列化输出省略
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
    /// 按用户名读取账号和当前认证修订，账号不存在时返回空值
    pub async fn account(&self, username: &str) -> Result<Option<Account>> {
        self.repository.account(self, username).await
    }

    /// 读取管理面账号列表，返回结果携带认证修订
    pub async fn accounts(&self) -> Result<Vec<Account>> {
        self.repository.accounts().await
    }

    /// 新增账号，调用方须先完成用户名和角色校验并传入密码哈希
    pub async fn create_account(
        &self,
        username: &str,
        role: &str,
        password: &str,
        must_change: bool,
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
        self.seed_target_presets(&mut transaction, username).await?;
        transaction.commit().await?;
        Ok(())
    }

    /// 仅在管理员账号尚未创建时读取初始密码。
    pub async fn needs_admin_password(&self) -> Result<bool> {
        Ok(self.account("admin").await?.is_none())
    }

    /// 初始化管理员账号及其目标预设。
    pub async fn bootstrap_admin(&self, initial_hash: Option<&str>) -> Result<()> {
        if self.account("admin").await?.is_none() {
            let password =
                initial_hash.ok_or_else(|| anyhow::anyhow!("首次启动需要初始管理员密码"))?;
            if let Err(error) = self.create_account("admin", "admin", password, false).await
                && !error
                    .downcast_ref::<sqlx::Error>()
                    .and_then(sqlx::Error::as_database_error)
                    .is_some_and(|error| error.is_unique_violation())
            {
                return Err(error);
            }
        }
        Ok(())
    }
}

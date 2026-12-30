//! 登录账号、管理员初始化和账号列表。

pub(crate) mod access;
pub(crate) mod deletion;
pub(crate) mod roles;
pub mod target_presets;
pub(crate) mod totp;
pub use access::{
    AccessChange, AccountAccessUpdate, DeviceAccess, DeviceAccessUpdate, DeviceDeletion,
};
pub use deletion::AccountDeletion;
pub use roles::RoleChange;

use crate::{
    Database,
    repository::{native_read, native_transaction},
};
use anyhow::{Result, ensure};
use serde::Serialize;

pub(crate) const ACCESS_AUDIT: &str = "INSERT INTO operation_audit( \
    happened_at,id,category,owner,subject,source_addr,action,reason,generation,protocol_version) \
    VALUES(?,?,'operation',?,?,'',?,'success','','')";

pub(crate) const ACCOUNT_LAYOUT: &str = "SELECT COUNT(*),
    COUNT(CASE WHEN username='admin' AND role='admin' THEN 1 END),
    COUNT(CASE WHEN (username='admin' AND role<>'admin')
        OR (username<>'admin' AND role NOT IN ('','admin','user')) THEN 1 END)
    FROM accounts";

pub(crate) fn accounts_need_admin(total: i64, admins: i64, invalid: i64) -> Result<bool> {
    ensure!(invalid == 0, "账号数据包含未支持的角色值");
    ensure!(
        total == 0 || admins == 1,
        "账号表非空且缺少内置管理员 admin"
    );
    Ok(total == 0)
}

fn unique_violation(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<sqlx::Error>()
        .and_then(sqlx::Error::as_database_error)
        .is_some_and(|error| error.is_unique_violation())
}

/// 认证账号和权限修订，密码哈希仅供服务端校验并从序列化输出省略
#[derive(Clone, Serialize)]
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

    /// 新增未关联角色的账号并要求首次登录改密，账号名称已使用时返回 `false`
    pub async fn create_account(&self, username: &str, password: &str) -> Result<bool> {
        ensure!(username != "admin", "admin 为内置保留账号");
        let result = self
            .insert_account(
                "INSERT INTO accounts(username,role,password,must_change)
                 SELECT ?,'',?,1
                 WHERE EXISTS(SELECT 1 FROM accounts WHERE username='admin' AND role='admin')",
                username,
                password,
            )
            .await;
        match result {
            Ok(true) => Ok(true),
            Ok(false) => anyhow::bail!("创建用户前需要初始化内置管理员"),
            Err(error) if unique_violation(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }

    async fn insert_account(
        &self,
        statement: &'static str,
        username: &str,
        password: &str,
    ) -> Result<bool> {
        let mut transaction = self.begin_native_write().await?;
        let inserted = native_transaction!(&mut transaction, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(statement)))
                .bind(username)
                .bind(password)
                .execute(connection)
                .await?
                .rows_affected()
                == 1
        });
        if inserted {
            self.seed_target_presets(&mut transaction, username).await?;
        }
        transaction.commit().await?;
        Ok(inserted)
    }

    async fn insert_admin(&self, password: &str) -> Result<bool> {
        // 将判空与写入放在同一条语句中，并发初始化由账号主键裁决。
        self.insert_account(
            "INSERT INTO accounts(username,role,password,must_change)
             SELECT ?,'admin',?,0 WHERE NOT EXISTS(SELECT 1 FROM accounts)",
            "admin",
            password,
        )
        .await
    }

    /// 离线初始化命令只允许在账号表为空时写入管理员密码哈希
    pub async fn init_password(&self, password: &str) -> Result<()> {
        ensure!(self.needs_admin_password().await?, "内置管理员已存在");
        ensure!(self.insert_admin(password).await?, "内置管理员已存在");
        Ok(())
    }

    /// 一次查询验证账号角色及管理员唯一性，只有空账号表需要初始密码
    pub async fn needs_admin_password(&self) -> Result<bool> {
        let (total, admins, invalid): (i64, i64, i64) = native_read!(self, pool, {
            sqlx::query_as(ACCOUNT_LAYOUT).fetch_one(pool).await
        })?;
        accounts_need_admin(total, admins, invalid)
    }

    /// 仅在账号表为空时初始化管理员，后续启动沿用已经保存的密码
    pub async fn bootstrap_admin(&self, initial_hash: Option<&str>) -> Result<()> {
        if !self.needs_admin_password().await? {
            return Ok(());
        }
        let password = initial_hash.ok_or_else(|| anyhow::anyhow!("首次启动需要初始管理员密码"))?;
        match self.insert_admin(password).await {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(error) if unique_violation(&error) => {}
            Err(error) => return Err(error),
        }
        ensure!(
            !self.needs_admin_password().await?,
            "内置管理员初始化未完成"
        );
        Ok(())
    }
}

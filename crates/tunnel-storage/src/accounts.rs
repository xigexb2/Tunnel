//! 登录账号、管理员初始化和账号列表。

use crate::{Database, row};
use anyhow::Result;
use serde::Serialize;
use sqlx::{FromRow, Row, any::AnyRow};

#[derive(Serialize)]
pub struct Account {
    pub username: String,
    pub role: String,
    pub must_change: bool,
    #[serde(skip)]
    pub password: String,
}

impl FromRow<'_, AnyRow> for Account {
    fn from_row(row: &AnyRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            username: row.try_get("username")?,
            role: row.try_get("role")?,
            must_change: row.try_get::<i64, _>("must_change")? != 0,
            password: row::utf8(row, "password")?,
        })
    }
}

impl Database {
    pub async fn account(&self, username: &str) -> Result<Option<Account>> {
        Ok(
            sqlx::query_as(&self.sql("SELECT * FROM accounts WHERE username=?"))
                .bind(username)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub async fn accounts(&self) -> Result<Vec<Account>> {
        Ok(
            sqlx::query_as("SELECT * FROM accounts ORDER BY username LIMIT 500")
                .fetch_all(&self.pool)
                .await?,
        )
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
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn change_password(&self, username: &str, current: &str, new: &str) -> Result<bool> {
        let result =
            sqlx::query(&self.sql(
                "UPDATE accounts SET password=?,must_change=0 WHERE username=? AND password=?",
            ))
            .bind(new)
            .bind(username)
            .bind(current)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() == 1)
    }

    /// 把单管理员时代的密码和资产迁入 admin 的独立空间。
    pub async fn bootstrap_admin(&self, default_hash: &str) -> Result<()> {
        if self.account("admin").await?.is_none() {
            let old = sqlx::query("SELECT password FROM admin WHERE id=1")
                .fetch_optional(&self.pool)
                .await?;
            let password = old.as_ref().map(|row| row::utf8(row, 0)).transpose()?;
            if let Err(error) = self
                .create_account(
                    "admin",
                    "admin",
                    password.as_deref().unwrap_or(default_hash),
                    password.is_none(),
                )
                .await
                && self.account("admin").await?.is_none()
            {
                return Err(error);
            }
        }
        sqlx::query("INSERT INTO device_owners(device,owner) SELECT id,'admin' FROM devices d WHERE NOT EXISTS(SELECT 1 FROM device_owners o WHERE o.device=d.id)")
            .execute(&self.pool)
            .await?;
        sqlx::query("INSERT INTO account_routes(owner,path,label,kind,provider,visitor,target,enabled) SELECT 'admin',m.path,m.label,m.kind,m.provider,m.visitor,m.target,m.enabled FROM mappings m WHERE NOT EXISTS(SELECT 1 FROM account_routes a WHERE a.owner='admin' AND a.path=m.path)")
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

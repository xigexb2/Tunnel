//! 账号及设备的可恢复启停状态，历史记录默认为启用。

mod device;
pub use device::{DeviceAccess, DeviceAccessUpdate};

use anyhow::{Context, Result, ensure};
use serde::Serializer;
use sqlx::{Any, Transaction};
use uuid::Uuid;

use crate::{Account, Database};

pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS account_access_state (
        owner VARCHAR(40) NOT NULL PRIMARY KEY, enabled BIGINT NOT NULL, revision BIGINT NOT NULL,
        FOREIGN KEY(owner) REFERENCES accounts(username)
    )",
    "CREATE TABLE IF NOT EXISTS device_access_state (
        device VARCHAR(36) NOT NULL PRIMARY KEY, enabled BIGINT NOT NULL, revision BIGINT NOT NULL,
        FOREIGN KEY(device) REFERENCES devices(id)
    )",
];

pub enum AccessChange<T> {
    Applied(T),
    Missing,
    Conflict,
    Protected,
}

pub struct AccountAccessUpdate<'a> {
    pub actor: &'a str,
    pub expected_revision: i64,
    pub enabled: Option<bool>,
    pub role: Option<&'a str>,
    pub password_hash: Option<&'a str>,
    pub now_ms: i64,
}

pub(super) fn serialize_revision<S: Serializer>(
    revision: &i64,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_str(revision)
}

impl Database {
    /// 持久化会话代次和管理审计，验证期与写入期都检查当前账号。
    pub async fn set_account_access(
        &self,
        owner: &str,
        update: AccountAccessUpdate<'_>,
    ) -> Result<AccessChange<(Account, Vec<String>)>> {
        ensure!(
            update
                .role
                .is_none_or(|role| matches!(role, "maintainer" | "operator" | "viewer")),
            "账号角色无效"
        );
        let mut tx = self.begin_write().await?;
        let Some(mut account) = lock_account(self, &mut tx, owner).await? else {
            return Ok(AccessChange::Missing);
        };
        if account.role == "admin" {
            return Ok(AccessChange::Protected);
        }
        if account.revision != update.expected_revision {
            return Ok(AccessChange::Conflict);
        }
        let was_usable = account.enabled && account.role != "viewer";
        account.enabled = update.enabled.unwrap_or(account.enabled);
        if let Some(role) = update.role {
            account.role = role.to_owned();
        }
        if let Some(password) = update.password_hash {
            account.password = password.to_owned();
            account.must_change = true;
        }
        sqlx::query(
            &self.sql("UPDATE accounts SET role=?,password=?,must_change=? WHERE username=?"),
        )
        .bind(&account.role)
        .bind(&account.password)
        .bind(i64::from(account.must_change))
        .bind(owner)
        .execute(&mut **tx)
        .await?;
        account.revision = write_account_access(self, &mut tx, &account).await?;
        let devices = if was_usable && (!account.enabled || account.role == "viewer") {
            sqlx::query_scalar(&self.sql("SELECT device FROM device_owners WHERE owner=?"))
                .bind(owner)
                .fetch_all(&mut **tx)
                .await?
        } else {
            Vec::new()
        };
        if let Some(enabled) = update.enabled {
            let action = if enabled {
                "account_enabled"
            } else {
                "account_disabled"
            };
            audit(self, &mut tx, update.actor, owner, action, update.now_ms).await?;
        }
        if update.role.is_some() {
            audit(
                self,
                &mut tx,
                update.actor,
                owner,
                "account_role_updated",
                update.now_ms,
            )
            .await?;
        }
        if update.password_hash.is_some() {
            audit(
                self,
                &mut tx,
                update.actor,
                owner,
                "account_password_reset",
                update.now_ms,
            )
            .await?;
        }
        tx.commit().await?;
        Ok(AccessChange::Applied((account, devices)))
    }

    pub async fn change_password(&self, account: &Account, new: &str) -> Result<bool> {
        let mut tx = self.begin_write().await?;
        let Some(current) = lock_account(self, &mut tx, &account.username).await? else {
            return Ok(false);
        };
        if !current.enabled
            || current.revision != account.revision
            || current.password != account.password
        {
            return Ok(false);
        }
        sqlx::query(&self.sql("UPDATE accounts SET password=?,must_change=0 WHERE username=?"))
            .bind(new)
            .bind(&account.username)
            .execute(&mut **tx)
            .await?;
        write_account_access(self, &mut tx, &current).await?;
        tx.commit().await?;
        Ok(true)
    }
}

async fn lock_account(
    db: &Database,
    tx: &mut Transaction<'_, Any>,
    owner: &str,
) -> Result<Option<Account>> {
    sqlx::query(&db.sql("UPDATE accounts SET role=role WHERE username=? AND role<>'project'"))
        .bind(owner)
        .execute(&mut **tx)
        .await?;
    Ok(sqlx::query_as(&db.sql("SELECT a.*,COALESCE(s.enabled,1) AS access_enabled,COALESCE(s.revision,0) AS access_revision \
         FROM accounts a LEFT JOIN account_access_state s ON s.owner=a.username \
         WHERE a.username=? AND a.role<>'project'"))
        .bind(owner).fetch_optional(&mut **tx).await?)
}

async fn write_account_access(
    db: &Database,
    tx: &mut Transaction<'_, Any>,
    account: &Account,
) -> Result<i64> {
    let revision = account.revision.checked_add(1).context("账号版本超限")?;
    let result =
        sqlx::query(&db.sql("UPDATE account_access_state SET enabled=?,revision=? WHERE owner=?"))
            .bind(i64::from(account.enabled))
            .bind(revision)
            .bind(&account.username)
            .execute(&mut **tx)
            .await?;
    if result.rows_affected() == 0 {
        sqlx::query(
            &db.sql("INSERT INTO account_access_state(owner,enabled,revision) VALUES(?,?,?)"),
        )
        .bind(&account.username)
        .bind(i64::from(account.enabled))
        .bind(revision)
        .execute(&mut **tx)
        .await?;
    }
    Ok(revision)
}

async fn audit(
    db: &Database,
    tx: &mut Transaction<'_, Any>,
    actor: &str,
    subject: &str,
    action: &str,
    now_ms: i64,
) -> Result<()> {
    sqlx::query(&db.sql("INSERT INTO operation_audit(happened_at,id,category,owner,subject,source_addr,action,reason,generation,protocol_version) \
        VALUES(?,?,'operation',?,?,'',?,'success','','')"))
        .bind(now_ms).bind(Uuid::new_v4().to_string()).bind(actor).bind(subject).bind(action)
        .execute(&mut **tx).await?;
    Ok(())
}

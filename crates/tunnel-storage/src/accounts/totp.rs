//! 账号动态验证码的密文存储、绑定状态和防重放时间步
//!
//! 创建时间：2026-12-05T15:50:58+08:00
//! 版本：0.0.1
//! 作者：xigexb

use crate::{
    Database,
    repository::{native_read, native_transaction},
};
use anyhow::{Context, Result, ensure};
use sqlx::Row;
use uuid::Uuid;

mod recovery;
pub(crate) use recovery::{RECOVERY_SCHEMA, REMOVE_RECOVERY};

/// 账号绑定表，时间步为 Unix 时间戳除以动态码周期后的非负整数
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS account_totp (
    owner VARCHAR(40) NOT NULL PRIMARY KEY, generation VARCHAR(36) NOT NULL,
    sealed_seed VARCHAR(96) NOT NULL, last_counter BIGINT NOT NULL CHECK (last_counter>=0),
    UNIQUE(owner,generation),
    FOREIGN KEY(owner) REFERENCES accounts(username) ON DELETE CASCADE
)";

/// 读取验证所需的密文和当前时间步
const SELECT: &str = "SELECT generation,sealed_seed,last_counter FROM account_totp WHERE owner=?";
/// 存在性查询仅提取非空的时间步值
const STATUS: &str = "SELECT last_counter FROM account_totp WHERE owner=?";
/// 根据账号、绑定代次和时间步裁决并发提交
const CONSUME: &str = "UPDATE account_totp SET last_counter=?
    WHERE owner=? AND generation=? AND last_counter<?";

/// 绑定代次区分同一账号解绑后重新绑定的密钥，时间步用于跨实例拒绝重放
pub struct AccountTotp {
    pub generation: Uuid,
    pub sealed_seed: String,
    pub last_counter: i64,
}

pub(crate) enum TotpChange<'a> {
    Add {
        generation: Uuid,
        sealed_seed: &'a str,
        counter: i64,
        recovery_hashes: &'a [String],
    },
    Remove {
        generation: Uuid,
        counter: i64,
    },
    Recover {
        generation: Uuid,
        code_hash: &'a str,
    },
}

impl Database {
    /// 读取是否已绑定动态验证码，不取回密钥密文
    ///
    /// 数据库查询失败时返回错误，调用方据此区分未绑定和读取失败。
    pub async fn has_account_totp(&self, username: &str) -> Result<bool> {
        let current: Option<i64> = native_read!(self, pool, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(self.sql(STATUS)))
                .bind(username)
                .fetch_optional(pool)
                .await?
        });
        Ok(current.is_some())
    }

    /// 读取验证动态码所需的绑定代次、密钥密文和最新已用时间步
    ///
    /// 没有绑定时返回 `None`。绑定代次无效或查询失败时返回错误。
    pub async fn account_totp(&self, username: &str) -> Result<Option<AccountTotp>> {
        let raw: Option<(String, String, i64)> = native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(SELECT)))
                .bind(username)
                .fetch_optional(pool)
                .await?
                .map(|row| {
                    // MySQL 二进制排序规则的文本字段同样采用 UTF-8 解码。
                    Ok::<_, sqlx::Error>((
                        row.try_get_unchecked(0)?,
                        row.try_get_unchecked(1)?,
                        row.try_get(2)?,
                    ))
                })
                .transpose()?
        });
        raw.map(|(generation, sealed_seed, last_counter)| {
            Ok(AccountTotp {
                generation: generation.parse().context("动态验证码绑定代次无效")?,
                sealed_seed,
                last_counter,
            })
        })
        .transpose()
    }

    /// 保存已确认的绑定和恢复码哈希，并消费首个时间步及撤销旧会话
    ///
    /// 账号修订或绑定状态冲突时返回 `false`。验证时间步、恢复码列表或提交失败时返回错误。
    /// 取消若发生在提交期间，调用方可重新读取绑定状态确认结果。
    pub async fn add_account_totp(
        &self,
        username: &str,
        expected_revision: i64,
        generation: Uuid,
        sealed_seed: &str,
        counter: i64,
        recovery_hashes: &[String],
    ) -> Result<bool> {
        ensure!(counter >= 0, "动态验证码时间步无效");
        recovery::validate_hashes(recovery_hashes)?;
        self.repository
            .change_totp(
                self,
                username,
                expected_revision,
                TotpChange::Add {
                    generation,
                    sealed_seed,
                    counter,
                    recovery_hashes,
                },
            )
            .await
    }

    /// 仅当前绑定可以向前消费一个时间步，数据库以单次条件更新裁决并发验证
    ///
    /// 返回 `true` 时已提交。返回 `false` 表示重复提交或原绑定已被移除。
    /// 取消若发生在提交期间，相同动态码再次提交会沿用同一个条件校验。
    pub async fn consume_account_totp(
        &self,
        username: &str,
        generation: Uuid,
        counter: i64,
    ) -> Result<bool> {
        ensure!(counter >= 0, "动态验证码时间步无效");
        let mut tx = self.begin_native_write().await?;
        let affected = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(CONSUME)))
                .bind(counter)
                .bind(username)
                .bind(generation.to_string())
                .bind(counter)
                .execute(connection)
                .await?
                .rows_affected()
        });
        tx.commit().await?;
        Ok(affected == 1)
    }

    /// 使用尚未消费的动态码解绑，成功时同时使账号旧会话失效
    ///
    /// 账号修订、绑定代次或时间步冲突时返回 `false`。
    /// 取消若发生在提交期间，调用方可重读绑定状态确认结果。
    pub async fn remove_account_totp(
        &self,
        username: &str,
        expected_revision: i64,
        generation: Uuid,
        counter: i64,
    ) -> Result<bool> {
        ensure!(counter >= 0, "动态验证码时间步无效");
        self.repository
            .change_totp(
                self,
                username,
                expected_revision,
                TotpChange::Remove {
                    generation,
                    counter,
                },
            )
            .await
    }
}

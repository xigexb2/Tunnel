//! 一次性恢复码按绑定代次存储并随绑定级联清除
//!
//! 创建时间：2026-12-05T15:54:32+08:00
//! 版本：0.0.1
//! 作者：xigexb

use super::TotpChange;
use crate::{
    Database,
    repository::{native_read, native_transaction},
};
use anyhow::{Result, ensure};
use std::collections::BTreeSet;
use uuid::Uuid;

/// 同一绑定下的恢复码哈希唯一，外键将哈希限制在对应账号和绑定代次
pub(crate) const RECOVERY_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS account_totp_recovery (
    owner VARCHAR(40) NOT NULL, generation VARCHAR(36) NOT NULL, code_hash VARCHAR(64) NOT NULL,
    PRIMARY KEY(owner,generation,code_hash),
    FOREIGN KEY(owner,generation) REFERENCES account_totp(owner,generation) ON DELETE CASCADE
)";

/// 删除一枚恢复码并以受影响行数确认是否首次消费
pub(crate) const REMOVE_RECOVERY: &str =
    "DELETE FROM account_totp_recovery WHERE owner=? AND generation=? AND code_hash=?";

/// 创建绑定时一次生成的恢复码数量
const RECOVERY_COUNT: usize = 10;

/// 判断恢复码摘要是否为 32 字节 SHA-256 的小写十六进制表示
fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

/// 检查绑定携带的哈希数量、编码和唯一性
pub(super) fn validate_hashes(hashes: &[String]) -> Result<()> {
    ensure!(
        hashes.len() == RECOVERY_COUNT && hashes.iter().all(|hash| valid_hash(hash)),
        "恢复码哈希格式或数量无效"
    );
    ensure!(
        hashes.iter().collect::<BTreeSet<_>>().len() == hashes.len(),
        "恢复码哈希重复"
    );
    Ok(())
}

impl Database {
    /// 读取指定绑定剩余的恢复码数量，哈希从不随数量返回
    ///
    /// 绑定已移除或恢复码已耗尽时返回零，查询失败时返回错误。
    pub async fn remaining_account_recovery_codes(
        &self,
        username: &str,
        generation: Uuid,
    ) -> Result<i64> {
        let statement =
            self.native_count_sql("FROM account_totp_recovery WHERE owner=? AND generation=?");
        Ok(native_read!(self, pool, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(&*statement))
                .bind(username)
                .bind(generation.to_string())
                .fetch_one(pool)
                .await?
        }))
    }

    /// 原子消费一枚恢复码，重复提交或绑定代次已变化时返回 false
    ///
    /// 恢复码哈希格式无效或数据库提交失败时返回错误。
    /// 取消若发生在提交期间，重试同一哈希仍受单次消费约束。
    pub async fn consume_account_recovery_code(
        &self,
        username: &str,
        generation: Uuid,
        code_hash: &str,
    ) -> Result<bool> {
        ensure!(valid_hash(code_hash), "恢复码哈希格式无效");
        let mut tx = self.begin_native_write().await?;
        let affected = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(REMOVE_RECOVERY)))
                .bind(username)
                .bind(generation.to_string())
                .bind(code_hash)
                .execute(connection)
                .await?
                .rows_affected()
        });
        tx.commit().await?;
        Ok(affected == 1)
    }

    /// 验证并消费恢复码、解除绑定、撤销旧会话，三个步骤在同一个写事务完成
    ///
    /// 账号修订、绑定代次或恢复码冲突时返回 `false`。
    /// 取消若发生在提交期间，调用方可重读绑定状态确认结果。
    pub async fn recover_account_totp(
        &self,
        username: &str,
        expected_revision: i64,
        generation: Uuid,
        code_hash: &str,
    ) -> Result<bool> {
        ensure!(valid_hash(code_hash), "恢复码哈希格式无效");
        self.repository
            .change_totp(
                self,
                username,
                expected_revision,
                TotpChange::Recover {
                    generation,
                    code_hash,
                },
            )
            .await
    }
}

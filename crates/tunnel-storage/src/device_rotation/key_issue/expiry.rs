//! 已持钥但从未确认的原生首证可在到期后重新申请。

use super::{DEVICE_KEY_SOURCE, Database, NativeTransaction, Result, native_transaction};
use std::fmt;

/// 已认证的原生申请对应一张过期且从未确认的首证。
#[derive(Debug)]
pub struct InitialCandidateExpired;

impl fmt::Display for InitialCandidateExpired {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("首次设备候选证书已过期")
    }
}

impl std::error::Error for InitialCandidateExpired {}

impl Database {
    pub(super) async fn expired_initial_candidate(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        fingerprint: &str,
        now: i64,
    ) -> Result<bool> {
        Ok(native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(concat!(
                "SELECT 1 FROM device_rotation_operations WHERE device=? AND candidate_fingerprint=? ",
                "AND source=? AND actor=? AND status='failed' AND expected_generation=0 AND candidate_expires<=?",
            ))))
            .bind(device)
            .bind(fingerprint)
            .bind(DEVICE_KEY_SOURCE)
            .bind(device)
            .bind(now)
            .fetch_optional(connection)
            .await?
            .is_some()
        }))
    }
}

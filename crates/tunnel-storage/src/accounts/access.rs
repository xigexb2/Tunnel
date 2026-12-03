//! 账号及设备的可恢复启停状态，历史记录默认为启用。

mod deletion;
pub use deletion::DeviceDeletion;
mod device;
pub(crate) use device::admitted_device;
pub use device::{DeviceAccess, DeviceAccessUpdate};

use anyhow::{Result, ensure};
use serde::Serializer;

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
        self.repository
            .set_account_access(self, owner, update)
            .await
    }

    pub async fn change_password(&self, account: &Account, new: &str) -> Result<bool> {
        self.repository
            .write_password(self, account, new, true)
            .await
    }

    /// 只替换仍匹配原密码和权限版本的密码散列，保留会话版本和首次改密标记
    pub async fn rehash_password(&self, account: &Account, new: &str) -> Result<bool> {
        self.repository
            .write_password(self, account, new, false)
            .await
    }
}

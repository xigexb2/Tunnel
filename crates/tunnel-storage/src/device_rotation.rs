//! 设备叶证书的持久化代次、策略和轮换操作。

mod key_issue;
mod operations;
mod recovery;
mod revocation;
mod rows;
mod runtime;
pub use key_issue::{InitialCandidateExpired, is_device_key_unavailable};
pub use operations::RotationAction;
pub use revocation::DeviceRevocation;

use crate::{
    Database, pki,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::{Context, Result};
use serde::Serialize;
use sqlx::{FromRow, Row};
use uuid::Uuid;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS device_identities (
    device VARCHAR(36) PRIMARY KEY, generation BIGINT NOT NULL,
    fingerprint VARCHAR(64) NOT NULL, expires_at BIGINT NOT NULL,
    FOREIGN KEY(device) REFERENCES clients(id)
);
CREATE TABLE IF NOT EXISTS device_rotation_policies (
    device VARCHAR(36) PRIMARY KEY, enabled BIGINT NOT NULL,
    renew_before_seconds BIGINT NOT NULL, version BIGINT NOT NULL,
    FOREIGN KEY(device) REFERENCES clients(id)
);
CREATE TABLE IF NOT EXISTS device_rotation_operations (
    id VARCHAR(36) NOT NULL UNIQUE, device VARCHAR(36) NOT NULL,
    status VARCHAR(20) NOT NULL, source VARCHAR(12) NOT NULL, actor VARCHAR(40) NOT NULL,
    expected_generation BIGINT NOT NULL, target_generation BIGINT NOT NULL,
    old_fingerprint VARCHAR(64) NOT NULL, candidate_fingerprint VARCHAR(64),
    candidate_expires BIGINT, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL,
    deadline BIGINT NOT NULL, drain_until BIGINT, error VARCHAR(160),
    PRIMARY KEY(device,id), FOREIGN KEY(device) REFERENCES clients(id)
);
CREATE TABLE IF NOT EXISTS device_rotation_requests (
    device VARCHAR(36) NOT NULL, request_key VARCHAR(36) NOT NULL, operation_id VARCHAR(36) NOT NULL,
    expected_generation BIGINT NOT NULL, PRIMARY KEY(device,request_key),
    FOREIGN KEY(operation_id) REFERENCES device_rotation_operations(id)
);
CREATE TABLE IF NOT EXISTS device_revocations (
    device VARCHAR(36) PRIMARY KEY, actor VARCHAR(40) NOT NULL, revoked_at BIGINT NOT NULL,
    generation BIGINT NOT NULL, fingerprint VARCHAR(64),
    FOREIGN KEY(device) REFERENCES clients(id), FOREIGN KEY(actor) REFERENCES accounts(username)
);
"#;

const DEFAULT_ROTATION_INTERVAL: i64 = 6 * 3600;
const OPERATION_WINDOW: i64 = 21_600;
const DRAIN_SECONDS: i64 = 3600;
const DEVICE_KEY_SOURCE: &str = "device_key";

#[derive(Clone)]
struct Identity {
    generation: i64,
    fingerprint: String,
    expires_at: i64,
}

/// 客户端证书轮换配置，轮换间隔及到期提前量均以秒为单位
#[derive(FromRow, Serialize)]
pub struct DeviceRotationPolicy {
    #[serde(serialize_with = "serialize_flag")]
    pub enabled: i64,
    pub renew_before_seconds: i64,
    pub version: i64,
    #[sqlx(skip)]
    pub interval_seconds: Option<i64>,
}

impl Default for DeviceRotationPolicy {
    fn default() -> Self {
        Self {
            enabled: 1,
            renew_before_seconds: DEFAULT_ROTATION_INTERVAL,
            version: 0,
            interval_seconds: Some(DEFAULT_ROTATION_INTERVAL),
        }
    }
}

impl DeviceRotationPolicy {
    fn next_at(&self, issued_at: i64, expires_at: i64) -> i64 {
        match self.interval_seconds {
            Some(interval) => (issued_at + interval).min(expires_at - 3600),
            None => expires_at - self.renew_before_seconds,
        }
    }
}

fn serialize_flag<S: serde::Serializer>(value: &i64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bool(*value != 0)
}

/// 单次设备证书轮换及进度，状态相关的操作按钮由当前证书代次推导
#[derive(Serialize)]
pub struct DeviceRotation {
    pub id: String,
    pub status: String,
    pub source: String,
    pub actor: String,
    pub expected_generation: i64,
    pub target_generation: i64,
    pub old_fingerprint: String,
    pub candidate_fingerprint: Option<String>,
    #[serde(skip)]
    candidate_expires: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    pub deadline: i64,
    pub drain_until: Option<i64>,
    pub error: Option<String>,
    pub can_cancel: bool,
    pub can_retry: bool,
}

impl DeviceRotation {
    /// 判断该轮换是否仍占用设备的活动操作位
    pub fn pending(&self) -> bool {
        matches!(
            self.status.as_str(),
            "waiting_client" | "verifying" | "draining" | "needs_attention"
        )
    }

    fn with_actions(mut self, identity: Option<&Identity>, now: i64) -> Self {
        self.can_cancel = self.status == "waiting_client" && self.deadline > now;
        self.can_retry = self.source != DEVICE_KEY_SOURCE
            && matches!(self.status.as_str(), "failed" | "cancelled")
            && identity
                .is_some_and(|id| id.generation == self.expected_generation && id.expires_at > now);
        self
    }
}

/// 当前证书代次、有效期、轮换策略、近期操作及永久吊销状态
#[derive(Serialize)]
pub struct DeviceRotationView {
    pub generation: i64,
    pub fingerprint: Option<String>,
    pub expires_at: Option<i64>,
    pub next_at: Option<i64>,
    pub policy: DeviceRotationPolicy,
    pub operations: Vec<DeviceRotation>,
    pub revocation: Option<DeviceRevocation>,
}

/// 区分资源不存在、当前状态禁止操作和底层持久化失败
#[derive(Debug)]
pub enum DeviceRotationError {
    Missing,
    Conflict(&'static str),
    Storage(anyhow::Error),
}

impl From<anyhow::Error> for DeviceRotationError {
    fn from(error: anyhow::Error) -> Self {
        Self::Storage(error)
    }
}

impl From<sqlx::Error> for DeviceRotationError {
    fn from(error: sqlx::Error) -> Self {
        Self::Storage(error.into())
    }
}

type Mutation<T> = Result<T, DeviceRotationError>;

impl Database {
    /// 三种数据库均在本事务内串行处理同一设备的证书变更。
    pub(crate) async fn lock_device(&self, tx: &mut NativeTransaction, device: &str) -> Result<()> {
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("UPDATE clients SET label=label WHERE id=?"),
            ))
            .bind(device)
            .execute(connection)
            .await?;
        });
        Ok(())
    }

    async fn identity(&self, tx: &mut NativeTransaction, device: &str) -> Result<Option<Identity>> {
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(
                self.sql("SELECT * FROM device_identities WHERE device=?"),
            ))
            .bind(device)
            .fetch_optional(connection)
            .await?
        }))
    }

    async fn certificate_issued_at(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        fingerprint: &str,
    ) -> Result<i64> {
        let chain: String = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "SELECT chain FROM certificates WHERE device=? AND fingerprint=?",
            )))
            .bind(device)
            .bind(fingerprint)
            .fetch_one(connection)
            .await?
            .try_get_unchecked(0)?
        });
        pki::device_certificate_issued_at(&chain)
    }

    async fn policy(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
    ) -> Result<DeviceRotationPolicy> {
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(
                self.sql("SELECT * FROM device_rotation_policies WHERE device=?"),
            ))
            .bind(device)
            .fetch_optional(connection)
            .await?
        })
        .unwrap_or_default())
    }

    async fn owner_matches(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        device: &str,
    ) -> Mutation<()> {
        let found = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "SELECT client_id FROM client_owners WHERE client_id=? AND owner=?",
            )))
            .bind(device)
            .bind(owner)
            .fetch_optional(connection)
            .await?
            .is_some()
        });
        found.then_some(()).ok_or(DeviceRotationError::Missing)
    }

    /// 操作与审计在同一事务内提交，只记录资源编号和结果。
    async fn audit_rotation(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        generation: i64,
        action: &str,
        reason: &str,
    ) -> Result<()> {
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
            "INSERT INTO operation_audit(happened_at,id,category,owner,subject,source_addr,action,reason,generation,protocol_version) \
             SELECT ?,?,'operation',owner,client_id,'',?,?,?,'' FROM client_owners WHERE client_id=?",
        )))
        .bind(pki::now() * 1000)
        .bind(Uuid::new_v4().to_string())
        .bind(action)
        .bind(reason)
        .bind(generation.to_string())
        .bind(device)
        .execute(connection)
        .await?;
        });
        Ok(())
    }

    async fn refresh_rotation(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        now: i64,
    ) -> Result<()> {
        // 调用方已锁定设备。先读取操作编号，避免 MySQL 范围更新锁住其他设备的插入间隙。
        let Some(operation) = self.active_rotation(tx, device).await? else {
            return Ok(());
        };
        let (status, error) = match operation.status.as_str() {
            "waiting_client" if operation.deadline <= now => {
                ("failed", Some("设备未在截止前领取证书"))
            }
            "verifying" | "needs_attention"
                if operation
                    .candidate_expires
                    .is_some_and(|expires| expires <= now) =>
            {
                ("failed", Some("候选证书到期，设备未确认"))
            }
            "verifying" if operation.deadline <= now => {
                ("needs_attention", Some("设备尚未用候选证书重新连接"))
            }
            "draining" if operation.drain_until.is_some_and(|until| until <= now) => {
                ("succeeded", None)
            }
            _ => return Ok(()),
        };
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE device_rotation_operations SET status=?,updated_at=?,error=COALESCE(?,error) WHERE id=?",
            )))
            .bind(status)
            .bind(now)
            .bind(error)
            .bind(&operation.id)
            .execute(connection)
            .await?;
        });
        Ok(())
    }

    async fn active_rotation(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
    ) -> Result<Option<DeviceRotation>> {
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql("SELECT * FROM device_rotation_operations WHERE device=? AND status IN ('waiting_client','verifying','draining','needs_attention') LIMIT 1")))
            .bind(device).fetch_optional(connection).await?
        }))
    }
}

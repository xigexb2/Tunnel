//! 设备叶证书的持久化代次、策略和轮换操作。

mod operations;
mod revocation;
mod rows;
mod runtime;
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
    FOREIGN KEY(device) REFERENCES devices(id)
);
CREATE TABLE IF NOT EXISTS device_rotation_policies (
    device VARCHAR(36) PRIMARY KEY, enabled BIGINT NOT NULL,
    renew_before_seconds BIGINT NOT NULL, version BIGINT NOT NULL,
    FOREIGN KEY(device) REFERENCES devices(id)
);
CREATE TABLE IF NOT EXISTS device_rotation_operations (
    id VARCHAR(36) NOT NULL UNIQUE, device VARCHAR(36) NOT NULL,
    status VARCHAR(20) NOT NULL, source VARCHAR(12) NOT NULL, actor VARCHAR(40) NOT NULL,
    expected_generation BIGINT NOT NULL, target_generation BIGINT NOT NULL,
    old_fingerprint VARCHAR(64) NOT NULL, candidate_fingerprint VARCHAR(64),
    candidate_expires BIGINT, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL,
    deadline BIGINT NOT NULL, drain_until BIGINT, error VARCHAR(160),
    PRIMARY KEY(device,id), FOREIGN KEY(device) REFERENCES devices(id)
);
CREATE TABLE IF NOT EXISTS device_rotation_requests (
    device VARCHAR(36) NOT NULL, request_key VARCHAR(36) NOT NULL, operation_id VARCHAR(36) NOT NULL,
    expected_generation BIGINT NOT NULL, PRIMARY KEY(device,request_key),
    FOREIGN KEY(operation_id) REFERENCES device_rotation_operations(id)
);
CREATE TABLE IF NOT EXISTS device_revocations (
    device VARCHAR(36) PRIMARY KEY, actor VARCHAR(40) NOT NULL, revoked_at BIGINT NOT NULL,
    generation BIGINT NOT NULL, fingerprint VARCHAR(64),
    FOREIGN KEY(device) REFERENCES devices(id), FOREIGN KEY(actor) REFERENCES accounts(username)
);
"#;

const DEFAULT_RENEW_BEFORE: i64 = 43_200;
const OPERATION_WINDOW: i64 = 21_600;
const DRAIN_SECONDS: i64 = 3600;

#[derive(Clone)]
struct Identity {
    generation: i64,
    fingerprint: String,
    expires_at: i64,
}

#[derive(FromRow, Serialize)]
pub struct DeviceRotationPolicy {
    #[serde(serialize_with = "serialize_flag")]
    pub enabled: i64,
    pub renew_before_seconds: i64,
    pub version: i64,
}

impl Default for DeviceRotationPolicy {
    fn default() -> Self {
        Self {
            enabled: 1,
            renew_before_seconds: DEFAULT_RENEW_BEFORE,
            version: 0,
        }
    }
}

fn serialize_flag<S: serde::Serializer>(value: &i64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bool(*value != 0)
}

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
    pub fn pending(&self) -> bool {
        matches!(
            self.status.as_str(),
            "waiting_client" | "verifying" | "draining" | "needs_attention"
        )
    }

    fn with_actions(mut self, identity: Option<&Identity>, now: i64) -> Self {
        self.can_cancel = self.status == "waiting_client" && self.deadline > now;
        self.can_retry = matches!(self.status.as_str(), "failed" | "cancelled")
            && identity
                .is_some_and(|id| id.generation == self.expected_generation && id.expires_at > now);
        self
    }
}

#[derive(Serialize)]
pub struct DeviceRotationView {
    pub generation: i64,
    pub fingerprint: Option<String>,
    pub expires_at: Option<i64>,
    pub policy: DeviceRotationPolicy,
    pub operations: Vec<DeviceRotation>,
    pub revocation: Option<DeviceRevocation>,
}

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
            sqlx::query(&self.sql("UPDATE devices SET rotate=rotate WHERE id=?"))
                .bind(device)
                .execute(connection)
                .await?;
        });
        Ok(())
    }

    async fn identity(&self, tx: &mut NativeTransaction, device: &str) -> Result<Option<Identity>> {
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(&self.sql("SELECT * FROM device_identities WHERE device=?"))
                .bind(device)
                .fetch_optional(connection)
                .await?
        }))
    }

    async fn policy(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
    ) -> Result<DeviceRotationPolicy> {
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(&self.sql("SELECT * FROM device_rotation_policies WHERE device=?"))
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
            sqlx::query(&self.sql("SELECT device FROM device_owners WHERE device=? AND owner=?"))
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
            sqlx::query(&self.sql(
            "INSERT INTO operation_audit(happened_at,id,category,owner,subject,source_addr,action,reason,generation,protocol_version) \
             SELECT ?,?,'operation',owner,device,'',?,?,?,'' FROM device_owners WHERE device=?",
        ))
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

    async fn adopt_device_identity(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        certificate: &str,
    ) -> Result<Identity> {
        if let Some(identity) = self.identity(tx, device).await? {
            return Ok(identity);
        }
        let expires_at = native_transaction!(tx, connection, {
            sqlx::query_scalar(
                &self.sql("SELECT expires FROM certificates WHERE device=? AND fingerprint=?"),
            )
            .bind(device)
            .bind(certificate)
            .fetch_optional(connection)
            .await?
        })
        .context("设备证书不存在")?;
        native_transaction!(tx, connection, {
            sqlx::query(&self.sql("INSERT INTO device_identities (device,generation,fingerprint,expires_at) VALUES (?,1,?,?)"))
            .bind(device).bind(certificate).bind(expires_at).execute(connection).await?;
        });
        Ok(Identity {
            generation: 1,
            fingerprint: certificate.to_owned(),
            expires_at,
        })
    }

    async fn identity_for_management(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
    ) -> Result<Option<Identity>> {
        if let Some(identity) = self.identity(tx, device).await? {
            return Ok(Some(identity));
        }
        native_transaction!(tx, connection, {
            let latest = sqlx::query(&self.sql(
            "SELECT fingerprint, expires FROM certificates WHERE device=? ORDER BY expires DESC,fingerprint DESC LIMIT 1",
            )).bind(device).fetch_optional(connection).await?;
            latest
                .map(|row| {
                    Ok(Identity {
                        generation: 1,
                        fingerprint: row.try_get_unchecked("fingerprint")?,
                        expires_at: row.try_get("expires")?,
                    })
                })
                .transpose()
        })
    }

    async fn refresh_rotation(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        now: i64,
    ) -> Result<()> {
        for query in [
            "UPDATE device_rotation_operations SET status='failed',updated_at=?,error='设备未在截止前领取证书' WHERE device=? AND status='waiting_client' AND deadline<=?",
            "UPDATE device_rotation_operations SET status='failed',updated_at=?,error='候选证书到期，设备未确认' WHERE device=? AND status IN ('verifying','needs_attention') AND candidate_expires<=?",
            "UPDATE device_rotation_operations SET status='needs_attention',updated_at=?,error='设备尚未用候选证书重新连接' WHERE device=? AND status='verifying' AND deadline<=?",
            "UPDATE device_rotation_operations SET status='succeeded',updated_at=? WHERE device=? AND status='draining' AND drain_until<=?",
        ] {
            native_transaction!(tx, connection, {
                sqlx::query(&self.sql(query))
                    .bind(now)
                    .bind(device)
                    .bind(now)
                    .execute(connection)
                    .await?;
            });
        }
        Ok(())
    }

    async fn active_rotation(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
    ) -> Result<Option<DeviceRotation>> {
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(&self.sql("SELECT * FROM device_rotation_operations WHERE device=? AND status IN ('waiting_client','verifying','draining','needs_attention') LIMIT 1"))
            .bind(device).fetch_optional(connection).await?
        }))
    }

    pub(crate) async fn activate_enrollment(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        certificate: &str,
    ) -> Result<()> {
        let identity = self.adopt_device_identity(tx, device, certificate).await?;
        anyhow::ensure!(
            identity.fingerprint == certificate,
            "注册授权不能覆盖活动证书"
        );
        Ok(())
    }
}

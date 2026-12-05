//! 管理的设备暂停与恢复，保留设备证书、映射和历史记录。

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use uuid::Uuid;

use super::{AccessChange, serialize_revision};
use crate::{
    Database,
    accounts::ACCESS_AUDIT,
    repository::{NativeTransaction, native_read, native_transaction},
};

// 设备接入与 MQTT 订阅同步使用同一持久授权条件。
macro_rules! admitted_device {
    ($device:literal) => {
        concat!(
            "NOT EXISTS(SELECT 1 FROM device_revocations r WHERE r.device=",
            $device,
            ") ",
            "AND NOT EXISTS(SELECT 1 FROM device_access_state s WHERE s.device=",
            $device,
            " AND s.enabled=0) ",
            "AND NOT EXISTS(SELECT 1 FROM client_owners owner_link JOIN accounts owner_account ",
            "ON owner_account.username=owner_link.owner LEFT JOIN account_access_state s ",
            "ON s.owner=owner_account.username WHERE owner_link.client_id=",
            $device,
            " AND (owner_account.role='viewer' OR s.enabled=0))",
        )
    };
}
pub(crate) use admitted_device;

const ADMITTED: &str = concat!(
    "SELECT COUNT(*) FROM clients d WHERE d.id=? AND ",
    admitted_device!("d.id"),
);

/// 设备启用状态和授权修订，修订号按字符串序列化
#[derive(Serialize)]
pub struct DeviceAccess {
    pub enabled: bool,
    #[serde(serialize_with = "serialize_revision")]
    pub revision: i64,
    pub revoked: bool,
}

/// 带预期修订的设备状态变更，`now_ms` 为 Unix 毫秒
pub struct DeviceAccessUpdate<'a> {
    pub actor: &'a str,
    pub expected_revision: i64,
    pub enabled: bool,
    pub now_ms: i64,
}

impl Database {
    /// 与账号停用串行化，防止并发创建设备时获得已经暂停的属主授权。
    pub(crate) async fn lock_device_owner(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
    ) -> Result<()> {
        let lock = self.sql("UPDATE accounts SET role=role WHERE username=?");
        let lookup = self.sql(
            "SELECT a.username FROM accounts a LEFT JOIN account_access_state s ON s.owner=a.username \
             WHERE a.username=? AND a.role IN ('admin','maintainer','operator') AND COALESCE(s.enabled,1)=1",
        );
        let found = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*lock))
                .bind(owner)
                .execute(&mut *connection)
                .await?;
            sqlx::query(sqlx::AssertSqlSafe(&*lookup))
                .bind(owner)
                .fetch_optional(connection)
                .await?
                .is_some()
        });
        ensure!(found, "设备所属账号当前禁止接入");
        Ok(())
    }

    /// 检查设备或其所属账号是否已阻止准入
    pub async fn device_admission_blocked(&self, device: &str) -> Result<bool> {
        let query = self.sql(ADMITTED);
        let admitted = native_read!(self, pool, {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*query))
                .bind(device)
                .fetch_one(pool)
                .await
        })?;
        Ok(admitted == 0)
    }

    /// 在调用方事务的快照中检查设备准入状态
    pub(crate) async fn device_admission_blocked_in(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
    ) -> Result<bool> {
        let query = self.sql(ADMITTED);
        let admitted = native_transaction!(tx, connection, {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*query))
                .bind(device)
                .fetch_one(connection)
                .await
        })?;
        Ok(admitted == 0)
    }

    /// 读取当前账号的设备授权，设备不存在或不归属时返回空值
    pub async fn device_access(&self, owner: &str, device: &str) -> Result<Option<DeviceAccess>> {
        let query = self.sql(
            "SELECT COALESCE(s.enabled,1),COALESCE(s.revision,0),
             (SELECT COUNT(*) FROM device_revocations r WHERE r.device=o.client_id)
             FROM client_owners o LEFT JOIN device_access_state s ON s.device=o.client_id
             WHERE o.owner=? AND o.client_id=?",
        );
        let access: Option<(i64, i64, i64)> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*query))
                .bind(owner)
                .bind(device)
                .fetch_optional(pool)
                .await
        })?;
        Ok(access.map(|(enabled, revision, revoked)| DeviceAccess {
            enabled: enabled != 0,
            revision,
            revoked: revoked != 0,
        }))
    }

    /// 按预期修订更新授权与安全审计，拒绝被永久吊销的设备
    pub async fn set_device_access(
        &self,
        owner: &str,
        device: &str,
        update: DeviceAccessUpdate<'_>,
    ) -> Result<AccessChange<DeviceAccess>> {
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, device).await?;
        let query = self.sql("SELECT client_id FROM client_owners WHERE owner=? AND client_id=?");
        let found = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*query))
                .bind(owner)
                .bind(device)
                .fetch_optional(connection)
                .await?
                .is_some()
        });
        if !found {
            return Ok(AccessChange::Missing);
        }
        let query = self.sql("SELECT revoked_at FROM device_revocations WHERE device=?");
        let revoked = native_transaction!(&mut tx, connection, {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*query))
                .bind(device)
                .fetch_optional(connection)
                .await
        })?;
        if revoked.is_some() {
            return Ok(AccessChange::Protected);
        }
        let query = self.sql("SELECT revision FROM device_access_state WHERE device=?");
        let access = native_transaction!(&mut tx, connection, {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*query))
                .bind(device)
                .fetch_optional(connection)
                .await
        })?;
        let revision = access.unwrap_or(0);
        if revision != update.expected_revision {
            return Ok(AccessChange::Conflict);
        }
        let revision = revision.checked_add(1).context("设备授权版本超限")?;
        if access.is_some() {
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "UPDATE device_access_state SET enabled=?,revision=? WHERE device=?",
                )))
                .bind(i64::from(update.enabled))
                .bind(revision)
                .bind(device)
                .execute(connection)
                .await?;
            });
        } else {
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "INSERT INTO device_access_state(device,enabled,revision) VALUES(?,?,?)",
                )))
                .bind(device)
                .bind(i64::from(update.enabled))
                .bind(revision)
                .execute(connection)
                .await?;
            });
        }
        let action = if update.enabled {
            "device_enabled"
        } else {
            "device_disabled"
        };
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(ACCESS_AUDIT)))
                .bind(update.now_ms)
                .bind(Uuid::new_v4().to_string())
                .bind(update.actor)
                .bind(device)
                .bind(action)
                .execute(connection)
                .await?;
        });
        tx.commit().await?;
        Ok(AccessChange::Applied(DeviceAccess {
            enabled: update.enabled,
            revision,
            revoked: false,
        }))
    }
}

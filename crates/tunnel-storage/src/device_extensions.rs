//! 设备扩展使用同一事务保存期望版本、回执和操作历史

mod read;

use super::{
    Database,
    configuration_history::{ConfigurationEvent, Operation, Phase, ResourceKind},
    repository::{NativeTransaction, native_transaction},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sqlx::Row;
use tunnel_protocol::device_extensions::{MAX_CONFIG_BYTES, Profile};
use uuid::Uuid;

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS device_runtime_extensions (
    device VARCHAR(36) PRIMARY KEY,
    revision BIGINT NOT NULL,
    profile TEXT NOT NULL,
    applied_revision BIGINT NOT NULL DEFAULT 0,
    applied BIGINT NOT NULL DEFAULT 0,
    FOREIGN KEY(device) REFERENCES devices(id))";

#[derive(Serialize)]
pub struct Extensions {
    pub revision: String,
    pub profile: Profile,
    pub applied_revision: String,
    pub applied: bool,
    pub operation_id: Option<String>,
}

pub enum ExtensionUpdate {
    Saved(Extensions),
    Conflict,
    Missing,
}

const ROLE: &str = "SELECT d.role FROM clients d JOIN client_owners o ON o.client_id=d.id
                   WHERE o.owner=? AND d.id=?";
impl Database {
    pub async fn set_device_extensions(
        &self,
        owner: &str,
        device: &str,
        expected: i64,
        config: Profile,
    ) -> Result<ExtensionUpdate> {
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, device).await?;
        let role = native_transaction!(&mut tx, connection, {
            let row = sqlx::query(sqlx::AssertSqlSafe(self.sql(ROLE)))
                .bind(owner)
                .bind(device)
                .fetch_optional(connection)
                .await?;
            row.map(|row| row.try_get_unchecked::<String, _>(0))
                .transpose()?
        });
        let Some(role) = role else {
            return Ok(ExtensionUpdate::Missing);
        };
        config.validate(&role)?;
        let json = serde_json::to_string(&config)?;
        ensure!(json.len() <= MAX_CONFIG_BYTES, "设备扩展超出上限");
        let stored: Option<(i64, i64, i64)> = native_transaction!(&mut tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
            "SELECT revision,applied_revision,applied FROM device_runtime_extensions WHERE device=?",
        )))
        .bind(device)
        .fetch_optional(connection)
        .await?
        });
        let (prior, applied_revision, applied) = stored.unwrap_or((0, 0, 0));
        if prior != expected {
            return Ok(ExtensionUpdate::Conflict);
        }
        let revision = expected.checked_add(1).context("设备扩展版本溢出")?;
        if stored.is_some() {
            if applied == 0
                && let Some(event) = self
                    .extension_operation(&mut tx, owner, device, prior)
                    .await?
            {
                self.append_configuration_event_native(
                    &mut tx,
                    &event.operation(),
                    Phase::Superseded,
                    "",
                    "newer_revision",
                )
                .await?;
            }
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE device_runtime_extensions SET revision=?,profile=?,applied=0 WHERE device=?",
            )))
            .bind(revision)
            .bind(&json)
            .bind(device)
            .execute(connection)
            .await?;
            });
        } else {
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO device_runtime_extensions (device,revision,profile) VALUES (?,?,?)",
            )))
            .bind(device)
            .bind(revision)
            .bind(&json)
            .execute(connection)
            .await?;
            });
        }
        let id = Uuid::new_v4().to_string();
        let operation = extension_operation(&id, owner, device, revision);
        self.append_configuration_event_native(&mut tx, &operation, Phase::Persisted, "", "saved")
            .await?;
        tx.commit().await?;
        Ok(ExtensionUpdate::Saved(Extensions {
            revision: revision.to_string(),
            profile: config,
            applied_revision: applied_revision.to_string(),
            applied: false,
            operation_id: Some(id),
        }))
    }

    pub async fn dispatch_device_extensions(
        &self,
        owner: &str,
        device: &str,
        revision: i64,
        session: &str,
    ) -> Result<bool> {
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, device).await?;
        let updated = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE device_runtime_extensions SET applied=0 WHERE device=? AND revision=?",
            )))
            .bind(device)
            .bind(revision)
            .execute(connection)
            .await?
            .rows_affected()
        });
        // MySQL 对原值更新可以返回零行，独立读取确定版本仍然存在。
        if updated == 0 && !self.current_extension(&mut tx, device, revision).await? {
            return Ok(false);
        }
        if let Some(event) = self
            .extension_operation(&mut tx, owner, device, revision)
            .await?
        {
            self.append_configuration_event_native(
                &mut tx,
                &event.operation(),
                Phase::Dispatched,
                session,
                "sent",
            )
            .await?;
        } else {
            let id = Uuid::new_v4().to_string();
            let operation = extension_operation(&id, owner, device, revision);
            self.append_configuration_event_native(
                &mut tx,
                &operation,
                Phase::Persisted,
                "",
                "migrated_existing",
            )
            .await?;
            self.append_configuration_event_native(
                &mut tx,
                &operation,
                Phase::Dispatched,
                session,
                "sent",
            )
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    pub async fn ack_device_extensions(
        &self,
        owner: &str,
        device: &str,
        revision: i64,
        session: &str,
        applied: bool,
    ) -> Result<()> {
        let mut tx = self.begin_native_write().await?;
        self.lock_device(&mut tx, device).await?;
        if !self.current_extension(&mut tx, device, revision).await? {
            return Ok(());
        }
        let Some(event) = self
            .extension_operation(&mut tx, owner, device, revision)
            .await?
        else {
            return Ok(());
        };
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE device_runtime_extensions SET applied_revision=?,applied=?
             WHERE device=? AND revision=?",
            )))
            .bind(revision)
            .bind(i64::from(applied))
            .bind(device)
            .bind(revision)
            .execute(connection)
            .await?;
        });
        let (phase, reason) = if applied {
            (Phase::Applied, "device_applied")
        } else {
            (Phase::Failed, "device_apply_failed")
        };
        self.append_configuration_event_native(&mut tx, &event.operation(), phase, session, reason)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn current_extension(
        &self,
        tx: &mut NativeTransaction,
        device: &str,
        revision: i64,
    ) -> Result<bool> {
        let current: Option<i64> = native_transaction!(tx, connection, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(
                self.sql("SELECT revision FROM device_runtime_extensions WHERE device=?"),
            ))
            .bind(device)
            .fetch_optional(connection)
            .await?
        });
        Ok(current == Some(revision))
    }

    async fn extension_operation(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        device: &str,
        revision: i64,
    ) -> Result<Option<ConfigurationEvent>> {
        if revision == 0 {
            return Ok(None);
        }
        self.configuration_revision_native(
            tx,
            owner,
            ResourceKind::DeviceRuntime,
            device,
            device,
            revision,
        )
        .await
    }
}

fn extension_operation<'a>(
    id: &'a str,
    owner: &'a str,
    device: &'a str,
    revision: i64,
) -> Operation<'a> {
    Operation {
        id,
        owner,
        resource: device,
        device,
        action: "save",
        kind: ResourceKind::DeviceRuntime,
        revision,
    }
}

//! 设备扩展使用同一事务保存期望版本、回执和操作历史

use super::{
    Database,
    configuration_history::{ConfigurationEvent, Operation, Phase, ResourceKind},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sqlx::{Any, AnyConnection, Row, Transaction};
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

impl Database {
    pub async fn extension_role(&self, owner: &str, device: &str) -> Result<Option<String>> {
        Ok(sqlx::query_scalar(&self.sql(
            "SELECT d.role FROM devices d JOIN device_owners o ON o.device=d.id
             WHERE o.owner=? AND d.id=?",
        ))
        .bind(owner)
        .bind(device)
        .fetch_optional(self.read_pool())
        .await?)
    }

    pub async fn device_extensions(&self, device: &str) -> Result<Extensions> {
        let mut connection = self.read_pool().acquire().await?;
        self.load_device_extensions(&mut connection, device).await
    }

    pub async fn owned_device_extensions(
        &self,
        owner: &str,
        device: &str,
        active_session: Option<Uuid>,
    ) -> Result<Extensions> {
        let mut tx = self.read_pool().begin().await?;
        let mut value = self.load_device_extensions(&mut tx, device).await?;
        let revision = value.revision.parse()?;
        if let Some(event) = self
            .extension_operation(&mut tx, owner, device, revision)
            .await?
        {
            value.operation_id = Some(event.operation_id);
        }
        if value.applied {
            value.applied = match (active_session, value.operation_id.as_deref()) {
                (Some(session), Some(operation)) => {
                    let confirmed: Option<String> = sqlx::query_scalar(&self.sql(
                        "SELECT phase FROM configuration_events WHERE operation_id=? AND device=?
                         AND session=? AND phase='applied'",
                    ))
                    .bind(operation)
                    .bind(device)
                    .bind(session.to_string())
                    .fetch_optional(&mut *tx)
                    .await?;
                    confirmed.is_some()
                }
                _ => false,
            };
        }
        tx.commit().await?;
        Ok(value)
    }

    async fn load_device_extensions(
        &self,
        connection: &mut AnyConnection,
        device: &str,
    ) -> Result<Extensions> {
        let stored = sqlx::query(&self.sql(
            "SELECT revision,profile,applied_revision,applied FROM device_runtime_extensions WHERE device=?",
        ))
        .bind(device)
        .fetch_optional(connection)
        .await?;
        let Some(row) = stored else {
            return Ok(Extensions {
                revision: "0".into(),
                profile: Profile::default(),
                applied_revision: "0".into(),
                applied: false,
                operation_id: None,
            });
        };
        let json = crate::row::utf8(&row, "profile")?;
        ensure!(json.len() <= MAX_CONFIG_BYTES, "已保存的设备扩展超出上限");
        Ok(Extensions {
            revision: row.try_get::<i64, _>("revision")?.to_string(),
            profile: serde_json::from_str(&json)?,
            applied_revision: row.try_get::<i64, _>("applied_revision")?.to_string(),
            applied: row.try_get::<i64, _>("applied")? == 1,
            operation_id: None,
        })
    }

    pub async fn set_device_extensions(
        &self,
        owner: &str,
        device: &str,
        expected: i64,
        config: Profile,
    ) -> Result<ExtensionUpdate> {
        let mut tx = self.begin_write().await?;
        self.lock_device(&mut tx, device).await?;
        let role: Option<String> = sqlx::query_scalar(&self.sql(
            "SELECT d.role FROM devices d JOIN device_owners o ON o.device=d.id
             WHERE o.owner=? AND d.id=?",
        ))
        .bind(owner)
        .bind(device)
        .fetch_optional(&mut **tx)
        .await?;
        let Some(role) = role else {
            return Ok(ExtensionUpdate::Missing);
        };
        config.validate(&role)?;
        let json = serde_json::to_string(&config)?;
        ensure!(json.len() <= MAX_CONFIG_BYTES, "设备扩展超出上限");
        let stored: Option<(i64, i64, i64)> = sqlx::query_as(&self.sql(
            "SELECT revision,applied_revision,applied FROM device_runtime_extensions WHERE device=?",
        ))
        .bind(device)
        .fetch_optional(&mut **tx)
        .await?;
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
                self.append_configuration_event(
                    &mut tx,
                    &event.operation(),
                    Phase::Superseded,
                    "",
                    "newer_revision",
                )
                .await?;
            }
            sqlx::query(&self.sql(
                "UPDATE device_runtime_extensions SET revision=?,profile=?,applied=0 WHERE device=?",
            ))
            .bind(revision)
            .bind(&json)
            .bind(device)
            .execute(&mut **tx)
            .await?;
        } else {
            sqlx::query(&self.sql(
                "INSERT INTO device_runtime_extensions (device,revision,profile) VALUES (?,?,?)",
            ))
            .bind(device)
            .bind(revision)
            .bind(&json)
            .execute(&mut **tx)
            .await?;
        }
        let id = Uuid::new_v4().to_string();
        let operation = extension_operation(&id, owner, device, revision);
        self.append_configuration_event(&mut tx, &operation, Phase::Persisted, "", "saved")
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
        let mut tx = self.begin_write().await?;
        self.lock_device(&mut tx, device).await?;
        let updated =
            sqlx::query(&self.sql(
                "UPDATE device_runtime_extensions SET applied=0 WHERE device=? AND revision=?",
            ))
            .bind(device)
            .bind(revision)
            .execute(&mut **tx)
            .await?;
        // MySQL 对原值更新可以返回零行，独立读取确定版本仍然存在。
        if updated.rows_affected() == 0
            && !self.current_extension(&mut tx, device, revision).await?
        {
            return Ok(false);
        }
        if let Some(event) = self
            .extension_operation(&mut tx, owner, device, revision)
            .await?
        {
            self.append_configuration_event(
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
            self.append_configuration_event(
                &mut tx,
                &operation,
                Phase::Persisted,
                "",
                "migrated_existing",
            )
            .await?;
            self.append_configuration_event(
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
        let mut tx = self.begin_write().await?;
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
        sqlx::query(&self.sql(
            "UPDATE device_runtime_extensions SET applied_revision=?,applied=?
             WHERE device=? AND revision=?",
        ))
        .bind(revision)
        .bind(i64::from(applied))
        .bind(device)
        .bind(revision)
        .execute(&mut **tx)
        .await?;
        let (phase, reason) = if applied {
            (Phase::Applied, "device_applied")
        } else {
            (Phase::Failed, "device_apply_failed")
        };
        self.append_configuration_event(&mut tx, &event.operation(), phase, session, reason)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn current_extension(
        &self,
        tx: &mut Transaction<'_, Any>,
        device: &str,
        revision: i64,
    ) -> Result<bool> {
        let current: Option<i64> = sqlx::query_scalar(
            &self.sql("SELECT revision FROM device_runtime_extensions WHERE device=?"),
        )
        .bind(device)
        .fetch_optional(&mut **tx)
        .await?;
        Ok(current == Some(revision))
    }

    async fn extension_operation(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        device: &str,
        revision: i64,
    ) -> Result<Option<ConfigurationEvent>> {
        if revision == 0 {
            return Ok(None);
        }
        self.configuration_revision(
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

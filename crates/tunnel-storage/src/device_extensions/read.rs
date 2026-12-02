//! 原生读事务核对设备运行配置与当前会话回执

use super::{Database, Extensions, MAX_CONFIG_BYTES, Profile, ROLE, Result, Uuid, ensure};
use crate::repository::{native_read, native_transaction};
use sqlx::Row;

const PROFILE: &str = "SELECT revision,profile,applied_revision,applied
                      FROM device_runtime_extensions WHERE device=?";

macro_rules! load_extensions {
    ($query:expr, $device:expr, $executor:expr) => {{
        let stored = sqlx::query($query)
            .bind($device)
            .fetch_optional($executor)
            .await?;
        match stored {
            Some(row) => {
                let json: String = row.try_get_unchecked("profile")?;
                decode_extensions(Some((
                    row.try_get("revision")?,
                    json,
                    row.try_get("applied_revision")?,
                    row.try_get("applied")?,
                )))
            }
            None => decode_extensions(None),
        }
    }};
}

impl Database {
    pub async fn extension_role(&self, owner: &str, device: &str) -> Result<Option<String>> {
        let statement = self.sql(ROLE);
        Ok(native_read!(self, pool, {
            let row = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(device)
                .fetch_optional(pool)
                .await?;
            row.map(|row| row.try_get_unchecked::<String, _>(0))
                .transpose()?
        }))
    }

    pub async fn device_extensions(&self, device: &str) -> Result<Extensions> {
        let statement = self.sql(PROFILE);
        native_read!(self, pool, {
            load_extensions!(sqlx::AssertSqlSafe(&*statement), device, pool)
        })
    }

    pub async fn owned_device_extensions(
        &self,
        owner: &str,
        device: &str,
        active_session: Option<Uuid>,
    ) -> Result<Extensions> {
        let mut tx = self.begin_native_read().await?;
        let statement = self.sql(PROFILE);
        let mut value = native_transaction!(&mut tx, connection, {
            load_extensions!(sqlx::AssertSqlSafe(&*statement), device, connection)?
        });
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
                    native_transaction!(&mut tx, connection, {
                        sqlx::query(sqlx::AssertSqlSafe(self.sql(
                        "SELECT phase FROM configuration_events WHERE operation_id=? AND device=?
                         AND session=? AND phase='applied'",
                    )))
                    .bind(operation)
                    .bind(device)
                    .bind(session.to_string())
                    .fetch_optional(connection)
                    .await?.is_some()
                    })
                }
                _ => false,
            };
        }
        tx.commit().await?;
        Ok(value)
    }
}

fn decode_extensions(stored: Option<(i64, String, i64, i64)>) -> Result<Extensions> {
    let (revision, profile, applied_revision, applied) =
        if let Some((revision, json, applied_revision, applied)) = stored {
            ensure!(json.len() <= MAX_CONFIG_BYTES, "已保存的设备扩展超出上限");
            (
                revision,
                serde_json::from_str(&json)?,
                applied_revision,
                applied,
            )
        } else {
            (0, Profile::default(), 0, 0)
        };
    Ok(Extensions {
        revision: revision.to_string(),
        profile,
        applied_revision: applied_revision.to_string(),
        applied: applied == 1,
        operation_id: None,
    })
}

//! 设备配置与管理写入同事务保存，由每条正式控制连接按代次重放。

use super::{Database, MappingChange};
use crate::configuration_history::{Operation, Phase, ResourceKind};
use crate::mappings::target::{INLINE_AUTHORITY_LIMIT, legacy_authority};
use crate::repository::{NativeTransaction, native_read, native_transaction};
use anyhow::Result;
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use tunnel_protocol::snapshot::Version;
use uuid::Uuid;

pub struct MappingAssignment {
    pub version: Version,
    pub path: String,
    pub target: Option<String>,
    pub device: String,
    owner: String,
    action: String,
}

impl MappingAssignment {
    fn operation<'a>(&'a self, id: &'a str) -> Operation<'a> {
        Operation {
            id,
            owner: &self.owner,
            kind: ResourceKind::Mapping,
            resource: &self.path,
            device: &self.device,
            action: &self.action,
            revision: self.version.revision,
        }
    }
}

macro_rules! mapping_assignment_row {
    ($driver_row:ty, $text:expr) => {
        impl FromRow<'_, $driver_row> for MappingAssignment {
            fn from_row(value: &$driver_row) -> sqlx::Result<Self> {
                let id = $text(value, "operation_id")?;
                let target = $text(value, "target_authority")?;
                Ok(Self {
                    version: Version {
                        operation_id: Uuid::parse_str(&id).map_err(decode)?,
                        revision: value.try_get("revision")?,
                    },
                    path: $text(value, "resource")?,
                    target: (!target.is_empty()).then_some(target),
                    device: $text(value, "device")?,
                    owner: $text(value, "owner")?,
                    action: $text(value, "action")?,
                })
            }
        }
    };
}

mapping_assignment_row!(SqliteRow, SqliteRow::try_get::<String, _>);
mapping_assignment_row!(PgRow, PgRow::try_get::<String, _>);
mapping_assignment_row!(MySqlRow, MySqlRow::try_get_unchecked::<String, _>);

fn decode(error: impl std::error::Error + Send + Sync + 'static) -> sqlx::Error {
    sqlx::Error::Decode(Box::new(error))
}

impl Database {
    pub async fn is_mapping_assignment_current(
        &self,
        assignment: &MappingAssignment,
    ) -> Result<bool> {
        let id = assignment.version.operation_id.to_string();
        let revision = native_read!(self, pool, {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(self.sql(CURRENT)))
                .bind(&assignment.device)
                .bind(&assignment.path)
                .bind(&id)
                .fetch_optional(pool)
                .await?
        });
        Ok(revision == Some(assignment.version.revision))
    }

    pub(super) async fn write_mapping_assignment(
        &self,
        tx: &mut NativeTransaction,
        change: &MappingChange,
        device: &str,
        action: &str,
        enabled: bool,
    ) -> Result<()> {
        let previous: Option<MappingAssignment> = native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
            "SELECT a.*,COALESCE(t.authority,a.target) AS target_authority FROM mapping_device_assignments a \
             LEFT JOIN mapping_assignment_targets t ON t.device=a.device AND t.resource=a.resource \
             WHERE a.device=? AND a.resource=? \
             AND NOT EXISTS (SELECT 1 FROM configuration_events e WHERE e.operation_id=a.operation_id \
             AND e.device=a.device AND e.phase='applied')",
        )))
        .bind(device)
        .bind(&change.desired.path)
        .fetch_optional(connection)
        .await?
        });
        if let Some(previous) = previous.filter(|previous| previous.version != change.version) {
            let id = previous.version.operation_id.to_string();
            self.append_configuration_event_native(
                tx,
                &previous.operation(&id),
                Phase::Superseded,
                "",
                "newer_operation",
            )
            .await?;
        }
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "DELETE FROM mapping_device_assignments WHERE device=? AND resource=?",
            )))
            .bind(device)
            .bind(&change.desired.path)
            .execute(connection)
            .await?;
        });
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO mapping_device_assignments \
            (device,resource,operation_id,owner,action,revision,target) VALUES(?,?,?,?,?,?,?)",
            )))
            .bind(device)
            .bind(&change.desired.path)
            .bind(change.version.operation_id.to_string())
            .bind(&change.owner)
            .bind(action)
            .bind(change.version.revision)
            .bind(if enabled {
                legacy_authority(&change.desired.target)
            } else {
                ""
            })
            .execute(connection)
            .await?;
        });
        if enabled && change.desired.target.len() > INLINE_AUTHORITY_LIMIT {
            native_transaction!(tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "INSERT INTO mapping_assignment_targets(device,resource,authority) VALUES(?,?,?)",
                )))
                .bind(device)
                .bind(&change.desired.path)
                .bind(&change.desired.target)
                .execute(connection)
                .await?;
            });
        }
        Ok(())
    }

    /// 按主键遍历一个设备的活动配置及撤销记录，每次只取有限条数。
    pub async fn due_mapping_assignments(
        &self,
        owner: &str,
        device: &str,
        session: &str,
        after: &str,
    ) -> Result<Vec<MappingAssignment>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT a.*,COALESCE(t.authority,a.target) AS target_authority FROM mapping_device_assignments a \
            LEFT JOIN mapping_assignment_targets t ON t.device=a.device AND t.resource=a.resource \
            WHERE a.device=? AND a.owner=? AND a.resource>? AND NOT EXISTS \
            (SELECT 1 FROM configuration_events e WHERE e.operation_id=a.operation_id \
             AND e.device=a.device AND e.session=? AND e.phase='applied') \
            ORDER BY a.resource LIMIT 16",
            )))
            .bind(device)
            .bind(owner)
            .bind(after)
            .bind(session)
            .fetch_all(pool)
            .await?
        }))
    }

    pub async fn mapping_assignment_pending(
        &self,
        device: &str,
        path: &str,
        revision: i64,
        session: &str,
    ) -> Result<bool> {
        Ok(native_read!(self, pool, {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(self.sql(
                "SELECT a.revision FROM mapping_device_assignments a \
            WHERE a.device=? AND a.resource=? AND a.revision=? AND a.target<>'' AND NOT EXISTS \
            (SELECT 1 FROM configuration_events e WHERE e.operation_id=a.operation_id \
             AND e.device=a.device AND e.session=? AND e.phase='applied')",
            )))
            .bind(device)
            .bind(path)
            .bind(revision)
            .bind(session)
            .fetch_optional(pool)
            .await?
        })
        .is_some())
    }

    pub async fn mapping_assignment_receipt(
        &self,
        assignment: &MappingAssignment,
        phase: Phase,
        session: &str,
        result: &str,
    ) -> Result<bool> {
        let mut tx = self.begin_native_write().await?;
        let id = assignment.version.operation_id.to_string();
        let current = native_transaction!(&mut tx, connection, {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(self.sql(CURRENT)))
                .bind(&assignment.device)
                .bind(&assignment.path)
                .bind(&id)
                .fetch_optional(connection)
                .await?
        });
        if current != Some(assignment.version.revision) {
            return Ok(false);
        }
        self.append_configuration_event_native(
            &mut tx,
            &assignment.operation(&id),
            phase,
            session,
            result,
        )
        .await?;
        if phase == Phase::Applied && assignment.target.is_none() {
            // 设备已确认撤销。保留历史，条件删除只允许清理该操作的撤销项。
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "DELETE FROM mapping_device_assignments WHERE device=? AND resource=? \
                 AND operation_id=? AND revision=? AND target=''",
                )))
                .bind(&assignment.device)
                .bind(&assignment.path)
                .bind(&id)
                .bind(assignment.version.revision)
                .execute(connection)
                .await?;
            });
        }
        tx.commit().await?;
        Ok(true)
    }

    pub async fn mapping_assignment_dispatched(
        &self,
        owner: &str,
        device: &str,
        path: &str,
        version: Version,
        session: &str,
    ) -> Result<()> {
        let id = version.operation_id.to_string();
        let item: Option<MappingAssignment> = native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT a.*,COALESCE(t.authority,a.target) AS target_authority FROM mapping_device_assignments a \
             LEFT JOIN mapping_assignment_targets t ON t.device=a.device AND t.resource=a.resource \
             WHERE a.device=? AND a.resource=? AND a.operation_id=? AND a.owner=? AND a.revision=?",
            )))
            .bind(device)
            .bind(path)
            .bind(&id)
            .bind(owner)
            .bind(version.revision)
            .fetch_optional(pool)
            .await?
        });
        if let Some(item) = item {
            self.record_configuration_event(
                &item.operation(&id),
                Phase::Dispatched,
                session,
                "snapshot_install",
            )
            .await?;
        }
        Ok(())
    }
}

const CURRENT: &str = "SELECT revision FROM mapping_device_assignments \
    WHERE device=? AND resource=? AND operation_id=?";

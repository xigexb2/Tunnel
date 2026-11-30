//! 设备配置与管理写入同事务保存，由每条正式控制连接按代次重放。

use super::{Database, MappingChange};
use crate::{
    configuration_history::{Operation, Phase, ResourceKind},
    row,
};
use anyhow::Result;
use sqlx::{Any, FromRow, Row, Transaction, any::AnyRow};
use std::net::SocketAddr;
use tunnel_protocol::snapshot::Version;
use uuid::Uuid;

pub struct MappingAssignment {
    pub version: Version,
    pub path: String,
    pub target: Option<SocketAddr>,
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

impl FromRow<'_, AnyRow> for MappingAssignment {
    fn from_row(value: &AnyRow) -> sqlx::Result<Self> {
        let id = row::utf8(value, "operation_id")?;
        let target = row::utf8(value, "target")?;
        Ok(Self {
            version: Version {
                operation_id: Uuid::parse_str(&id).map_err(decode)?,
                revision: value.try_get("revision")?,
            },
            path: row::utf8(value, "resource")?,
            target: if target.is_empty() {
                None
            } else {
                Some(target.parse().map_err(decode)?)
            },
            device: row::utf8(value, "device")?,
            owner: row::utf8(value, "owner")?,
            action: row::utf8(value, "action")?,
        })
    }
}

fn decode(error: impl std::error::Error + Send + Sync + 'static) -> sqlx::Error {
    sqlx::Error::Decode(Box::new(error))
}

impl Database {
    pub async fn is_mapping_assignment_current(
        &self,
        assignment: &MappingAssignment,
    ) -> Result<bool> {
        let id = assignment.version.operation_id.to_string();
        let revision = sqlx::query_scalar::<_, i64>(&self.sql(CURRENT))
            .bind(&assignment.device)
            .bind(&assignment.path)
            .bind(&id)
            .fetch_optional(self.read_pool())
            .await?;
        Ok(revision == Some(assignment.version.revision))
    }

    pub(super) async fn write_mapping_assignment(
        &self,
        tx: &mut Transaction<'_, Any>,
        change: &MappingChange,
        device: &str,
        action: &str,
        enabled: bool,
    ) -> Result<()> {
        let previous: Option<MappingAssignment> = sqlx::query_as(&self.sql(
            "SELECT a.* FROM mapping_device_assignments a WHERE a.device=? AND a.resource=? \
             AND NOT EXISTS (SELECT 1 FROM configuration_events e WHERE e.operation_id=a.operation_id \
             AND e.device=a.device AND e.phase='applied')",
        ))
        .bind(device)
        .bind(&change.desired.path)
        .fetch_optional(&mut **tx)
        .await?;
        if let Some(previous) = previous.filter(|previous| previous.version != change.version) {
            let id = previous.version.operation_id.to_string();
            self.append_configuration_event(
                tx,
                &previous.operation(&id),
                Phase::Superseded,
                "",
                "newer_operation",
            )
            .await?;
        }
        sqlx::query(
            &self.sql("DELETE FROM mapping_device_assignments WHERE device=? AND resource=?"),
        )
        .bind(device)
        .bind(&change.desired.path)
        .execute(&mut **tx)
        .await?;
        sqlx::query(&self.sql(
            "INSERT INTO mapping_device_assignments \
            (device,resource,operation_id,owner,action,revision,target) VALUES(?,?,?,?,?,?,?)",
        ))
        .bind(device)
        .bind(&change.desired.path)
        .bind(change.version.operation_id.to_string())
        .bind(&change.owner)
        .bind(action)
        .bind(change.version.revision)
        .bind(if enabled {
            change.desired.target.as_str()
        } else {
            ""
        })
        .execute(&mut **tx)
        .await?;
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
        Ok(sqlx::query_as(&self.sql(
            "SELECT a.* FROM mapping_device_assignments a \
            WHERE a.device=? AND a.owner=? AND a.resource>? AND NOT EXISTS \
            (SELECT 1 FROM configuration_events e WHERE e.operation_id=a.operation_id \
             AND e.device=a.device AND e.session=? AND e.phase='applied') \
            ORDER BY a.resource LIMIT 16",
        ))
        .bind(device)
        .bind(owner)
        .bind(after)
        .bind(session)
        .fetch_all(self.read_pool())
        .await?)
    }

    pub async fn mapping_assignment_pending(
        &self,
        device: &str,
        path: &str,
        revision: i64,
        session: &str,
    ) -> Result<bool> {
        Ok(sqlx::query_scalar::<_, i64>(&self.sql(
            "SELECT a.revision FROM mapping_device_assignments a \
            WHERE a.device=? AND a.resource=? AND a.revision=? AND a.target<>'' AND NOT EXISTS \
            (SELECT 1 FROM configuration_events e WHERE e.operation_id=a.operation_id \
             AND e.device=a.device AND e.session=? AND e.phase='applied')",
        ))
        .bind(device)
        .bind(path)
        .bind(revision)
        .bind(session)
        .fetch_optional(self.read_pool())
        .await?
        .is_some())
    }

    pub async fn mapping_assignment_receipt(
        &self,
        assignment: &MappingAssignment,
        phase: Phase,
        session: &str,
        result: &str,
    ) -> Result<bool> {
        let mut tx = self.begin_write().await?;
        let id = assignment.version.operation_id.to_string();
        let current = sqlx::query_scalar::<_, i64>(&self.sql(CURRENT))
            .bind(&assignment.device)
            .bind(&assignment.path)
            .bind(&id)
            .fetch_optional(&mut **tx)
            .await?;
        if current != Some(assignment.version.revision) {
            return Ok(false);
        }
        self.append_configuration_event(
            &mut tx,
            &assignment.operation(&id),
            phase,
            session,
            result,
        )
        .await?;
        if phase == Phase::Applied && assignment.target.is_none() {
            // 设备已确认撤销。保留历史，条件删除只允许清理该操作的撤销项。
            sqlx::query(&self.sql(
                "DELETE FROM mapping_device_assignments WHERE device=? AND resource=? \
                 AND operation_id=? AND revision=? AND target=''",
            ))
            .bind(&assignment.device)
            .bind(&assignment.path)
            .bind(&id)
            .bind(assignment.version.revision)
            .execute(&mut **tx)
            .await?;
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
        let item: Option<MappingAssignment> = sqlx::query_as(&self.sql(
            "SELECT * FROM mapping_device_assignments WHERE device=? AND resource=? \
             AND operation_id=? AND owner=? AND revision=?",
        ))
        .bind(device)
        .bind(path)
        .bind(&id)
        .bind(owner)
        .bind(version.revision)
        .fetch_optional(self.read_pool())
        .await?;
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

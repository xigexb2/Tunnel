//! 持久化 Web 配置操作与设备回执，历史中仅存标识和固定结果码。

mod query;

use crate::{Backend, Database, row};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sqlx::{Any, FromRow, Row, Transaction, any::AnyRow};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS configuration_events (
    operation_id VARCHAR(36) NOT NULL,
    owner VARCHAR(64) NOT NULL,
    kind VARCHAR(20) NOT NULL,
    resource VARCHAR(128) NOT NULL,
    device VARCHAR(36) NOT NULL,
    action VARCHAR(32) NOT NULL,
    revision BIGINT NOT NULL,
    phase VARCHAR(24) NOT NULL,
    session VARCHAR(36) NOT NULL,
    result VARCHAR(64) NOT NULL,
    happened_at BIGINT NOT NULL,
    PRIMARY KEY(operation_id,device,session,phase)
);
CREATE TABLE IF NOT EXISTS mapping_device_assignments (
    device VARCHAR(36) NOT NULL,
    resource VARCHAR(128) NOT NULL,
    operation_id VARCHAR(36) NOT NULL,
    owner VARCHAR(64) NOT NULL,
    action VARCHAR(32) NOT NULL,
    revision BIGINT NOT NULL,
    target VARCHAR(80) NOT NULL,
    PRIMARY KEY(device,resource)
);
"#;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Mapping,
    Visitor,
    DeviceRuntime,
    NativeGroup,
    PublicRoute,
}

impl ResourceKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Mapping => "mapping",
            Self::Visitor => "visitor",
            Self::DeviceRuntime => "device_runtime",
            Self::NativeGroup => "native_group",
            Self::PublicRoute => "public_route",
        }
    }

    fn parse(value: &str) -> sqlx::Result<Self> {
        match value {
            "mapping" => Ok(Self::Mapping),
            "visitor" => Ok(Self::Visitor),
            "device_runtime" => Ok(Self::DeviceRuntime),
            "native_group" => Ok(Self::NativeGroup),
            "public_route" => Ok(Self::PublicRoute),
            _ => Err(sqlx::Error::Protocol("配置资源类型无效".into())),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Persisted,
    Dispatched,
    Prepared,
    Committed,
    Applied,
    PlatformApplied,
    Failed,
    Superseded,
}

impl Phase {
    pub fn name(self) -> &'static str {
        match self {
            Self::Persisted => "persisted",
            Self::Dispatched => "dispatched",
            Self::Prepared => "prepared",
            Self::Committed => "committed",
            Self::Applied => "applied",
            Self::PlatformApplied => "platform_applied",
            Self::Failed => "failed",
            Self::Superseded => "superseded",
        }
    }

    fn parse(value: &str) -> sqlx::Result<Self> {
        match value {
            "persisted" => Ok(Self::Persisted),
            "dispatched" => Ok(Self::Dispatched),
            "prepared" => Ok(Self::Prepared),
            "committed" => Ok(Self::Committed),
            "applied" => Ok(Self::Applied),
            "platform_applied" => Ok(Self::PlatformApplied),
            "failed" => Ok(Self::Failed),
            "superseded" => Ok(Self::Superseded),
            _ => Err(sqlx::Error::Protocol("配置阶段无效".into())),
        }
    }
}

pub struct Operation<'a> {
    pub id: &'a str,
    pub owner: &'a str,
    pub kind: ResourceKind,
    pub resource: &'a str,
    pub device: &'a str,
    pub action: &'a str,
    pub revision: i64,
}

#[derive(Debug, Serialize)]
pub struct ConfigurationEvent {
    pub operation_id: String,
    pub owner: String,
    pub kind: ResourceKind,
    pub resource: String,
    pub device: String,
    pub action: String,
    pub revision: i64,
    pub phase: Phase,
    pub session: String,
    pub result: String,
    pub at: i64,
}

impl ConfigurationEvent {
    pub fn operation(&self) -> Operation<'_> {
        Operation {
            id: &self.operation_id,
            owner: &self.owner,
            kind: self.kind,
            resource: &self.resource,
            device: &self.device,
            action: &self.action,
            revision: self.revision,
        }
    }
}

impl FromRow<'_, AnyRow> for ConfigurationEvent {
    fn from_row(value: &AnyRow) -> sqlx::Result<Self> {
        Ok(Self {
            operation_id: row::utf8(value, "operation_id")?,
            owner: row::utf8(value, "owner")?,
            kind: ResourceKind::parse(&row::utf8(value, "kind")?)?,
            resource: row::utf8(value, "resource")?,
            device: row::utf8(value, "device")?,
            action: row::utf8(value, "action")?,
            revision: value.try_get("revision")?,
            phase: Phase::parse(&row::utf8(value, "phase")?)?,
            session: row::utf8(value, "session")?,
            result: row::utf8(value, "result")?,
            at: value.try_get("happened_at")?,
        })
    }
}

impl Database {
    /// 业务写入方可以在同一事务内追加事件。重放保留首次记录的时间和结果。
    pub async fn append_configuration_event(
        &self,
        tx: &mut Transaction<'_, Any>,
        operation: &Operation<'_>,
        phase: Phase,
        session: &str,
        result: &str,
    ) -> Result<()> {
        const INSERT: &str = "INSERT INTO configuration_events \
            (operation_id,owner,kind,resource,device,action,revision,phase,session,result,happened_at) \
            VALUES(?,?,?,?,?,?,?,?,?,?,?)";
        let conflict = match self.backend {
            Backend::Mysql => " ON DUPLICATE KEY UPDATE operation_id=operation_id",
            _ => " ON CONFLICT(operation_id,device,session,phase) DO NOTHING",
        };
        let statement = format!("{INSERT}{conflict}");
        let at = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        sqlx::query(&self.adapt_sql(&statement))
            .bind(operation.id)
            .bind(operation.owner)
            .bind(operation.kind.name())
            .bind(operation.resource)
            .bind(operation.device)
            .bind(operation.action)
            .bind(operation.revision)
            .bind(phase.name())
            .bind(session)
            .bind(result)
            .bind(at)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }

    /// 记录独立于业务写入事务的控制通道动作或网关生效结果。
    pub async fn record_configuration_event(
        &self,
        operation: &Operation<'_>,
        phase: Phase,
        session: &str,
        result: &str,
    ) -> Result<()> {
        let mut tx = self.begin_write().await?;
        self.append_configuration_event(&mut tx, operation, phase, session, result)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn configuration_operation(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<Option<ConfigurationEvent>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT * FROM configuration_events WHERE operation_id=? AND owner=? \
             AND phase='persisted' ORDER BY device LIMIT 1",
        ))
        .bind(id)
        .bind(owner)
        .fetch_optional(self.read_pool())
        .await?)
    }

    pub async fn configuration_revision(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        kind: ResourceKind,
        resource: &str,
        device: &str,
        revision: i64,
    ) -> Result<Option<ConfigurationEvent>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT * FROM configuration_events WHERE owner=? AND kind=? AND resource=? \
             AND device=? AND revision=? AND phase='persisted' ORDER BY happened_at DESC LIMIT 1",
        ))
        .bind(owner)
        .bind(kind.name())
        .bind(resource)
        .bind(device)
        .bind(revision)
        .fetch_optional(&mut **tx)
        .await?)
    }
}

pub use query::{HistoryFilter, HistoryPage};

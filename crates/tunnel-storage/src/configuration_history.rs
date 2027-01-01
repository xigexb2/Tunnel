//! 持久化 Web 配置操作与设备回执，历史中仅存标识和固定结果码。

mod query;

use crate::{
    Backend, Database,
    repository::{NativeTransaction, native_read, native_transaction},
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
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
    target TEXT NOT NULL,
    PRIMARY KEY(device,resource)
);
"#;

/// 配置回执对应的资源类别
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Mapping,
    Visitor,
    DeviceRuntime,
    NativeGroup,
    PublicRoute,
    Endpoint,
}

impl ResourceKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Mapping => "mapping",
            Self::Visitor => "visitor",
            Self::DeviceRuntime => "device_runtime",
            Self::NativeGroup => "native_group",
            Self::PublicRoute => "public_route",
            Self::Endpoint => "endpoint",
        }
    }

    fn parse(value: &str) -> sqlx::Result<Self> {
        match value {
            "mapping" => Ok(Self::Mapping),
            "visitor" => Ok(Self::Visitor),
            "device_runtime" => Ok(Self::DeviceRuntime),
            "native_group" => Ok(Self::NativeGroup),
            "public_route" => Ok(Self::PublicRoute),
            "endpoint" => Ok(Self::Endpoint),
            _ => Err(sqlx::Error::Protocol("配置资源类型无效".into())),
        }
    }
}

/// 配置从持久化、下发到生效的独立回执阶段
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

/// 借用的一次配置操作身份，用于关联各阶段回执
pub struct Operation<'a> {
    pub id: &'a str,
    pub owner: &'a str,
    pub kind: ResourceKind,
    pub resource: &'a str,
    pub device: &'a str,
    pub action: &'a str,
    pub revision: i64,
}

/// 一条有持久顺序的配置回执，携带操作、会话和结果信息
#[derive(Debug, Serialize)]
pub struct ConfigurationEvent {
    pub operation_id: String,
    pub owner: String,
    pub kind: ResourceKind,
    pub resource: String,
    /// 管理台展示用的资源名称，历史记录仍保留原始资源标识。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_name: Option<String>,
    pub device: String,
    /// 管理台展示用的客户端名称，找不到已删除客户端时为空。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub action: String,
    pub revision: i64,
    pub phase: Phase,
    pub session: String,
    pub result: String,
    pub at: i64,
}

impl ConfigurationEvent {
    /// 借用当前事件的操作标识和版本，便于为后续阶段追加回执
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

macro_rules! configuration_event_row {
    ($driver_row:ty, $text:expr) => {
        impl FromRow<'_, $driver_row> for ConfigurationEvent {
            fn from_row(value: &$driver_row) -> sqlx::Result<Self> {
                Ok(Self {
                    operation_id: $text(value, "operation_id")?,
                    owner: $text(value, "owner")?,
                    kind: ResourceKind::parse(&$text(value, "kind")?)?,
                    resource: $text(value, "resource")?,
                    resource_name: None,
                    device: $text(value, "device")?,
                    device_name: None,
                    action: $text(value, "action")?,
                    revision: value.try_get("revision")?,
                    phase: Phase::parse(&$text(value, "phase")?)?,
                    session: $text(value, "session")?,
                    result: $text(value, "result")?,
                    at: value.try_get("happened_at")?,
                })
            }
        }
    };
}

configuration_event_row!(SqliteRow, SqliteRow::try_get::<String, _>);
configuration_event_row!(PgRow, PgRow::try_get::<String, _>);
// MySQL 使用二进制排序规则，仍按显式声明的 UTF-8 业务文本解码。
configuration_event_row!(MySqlRow, MySqlRow::try_get_unchecked::<String, _>);

const INSERT: &str = "INSERT INTO configuration_events
    (operation_id,owner,kind,resource,device,action,revision,phase,session,result,happened_at)
    VALUES(?,?,?,?,?,?,?,?,?,?,?)";
const REVISION: &str = "SELECT * FROM configuration_events WHERE owner=? AND kind=? AND resource=?
    AND device=? AND revision=? AND phase='persisted' ORDER BY happened_at DESC LIMIT 1";

impl Database {
    /// 业务写入方可以在同一事务内追加事件。重放保留首次记录的时间和结果。
    pub(crate) async fn append_configuration_event_native(
        &self,
        tx: &mut NativeTransaction,
        operation: &Operation<'_>,
        phase: Phase,
        session: &str,
        result: &str,
    ) -> Result<()> {
        let conflict = match self.backend {
            Backend::Mysql => " ON DUPLICATE KEY UPDATE operation_id=operation_id",
            _ => " ON CONFLICT(operation_id,device,session,phase) DO NOTHING",
        };
        let query = format!("{INSERT}{conflict}");
        let statement = self.adapt_sql(&query);
        let at = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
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
                .execute(connection)
                .await?;
        });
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
        let mut tx = self.begin_native_write().await?;
        self.append_configuration_event_native(&mut tx, operation, phase, session, result)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// 按账号和操作编号返回首条持久化阶段回执，缺失时返回空值
    pub async fn configuration_operation(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<Option<ConfigurationEvent>> {
        let statement = self.sql(
            "SELECT * FROM configuration_events WHERE operation_id=? AND owner=? \
             AND phase='persisted' ORDER BY device LIMIT 1",
        );
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(id)
                .bind(owner)
                .fetch_optional(pool)
                .await?
        }))
    }

    /// 在现有驱动事务内查询指定资源、设备和版本最近的持久化回执
    pub(crate) async fn configuration_revision_native(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        kind: ResourceKind,
        resource: &str,
        device: &str,
        revision: i64,
    ) -> Result<Option<ConfigurationEvent>> {
        let statement = self.sql(REVISION);
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(kind.name())
                .bind(resource)
                .bind(device)
                .bind(revision)
                .fetch_optional(connection)
                .await?
        }))
    }
}

pub use query::{HistoryFilter, HistoryPage};

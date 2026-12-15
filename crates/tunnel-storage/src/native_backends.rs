//! 持久化原生映射的有序后端和主动探测策略。

use crate::configuration_history::{Operation, Phase};
use crate::mappings::provider;
use crate::repository::{NativeTransaction, native_read, native_transaction};
use crate::{Database, Mapping, PublicHealthCheck, PublicHealthKind, WebProxyError};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use std::{collections::HashSet, net::SocketAddr};

mod history;

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS native_route_backends (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL,
    member_order BIGINT NOT NULL CHECK(member_order BETWEEN 1 AND 7),
    provider VARCHAR(36), target VARCHAR(80) NOT NULL,
    PRIMARY KEY(owner,path,member_order), UNIQUE(owner,path,provider,target),
    FOREIGN KEY(owner,path) REFERENCES native_routes(owner,path) ON DELETE CASCADE,
    FOREIGN KEY(provider) REFERENCES clients(id)
);
"#;

const MAX_EXTRA_BACKENDS: usize = 7;

pub(super) const HEALTH_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS native_route_health (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, config TEXT NOT NULL,
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner,path) REFERENCES native_routes(owner,path) ON DELETE CASCADE
);
"#;

/// 原生映射额外提供端的目标及调度参数
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeBackend {
    pub provider: String,
    pub target: SocketAddr,
}

impl NativeBackend {
    pub fn normalize(&mut self) -> Result<()> {
        provider::normalize(&mut self.provider)?;
        tunnel_protocol::validate_target(self.target)
    }
}

macro_rules! native_backend_rows {
    ($driver_row:ty, $text:expr) => {
        impl FromRow<'_, $driver_row> for NativeBackend {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                Ok(Self {
                    provider: $text(row, "provider")?,
                    target: $text(row, "target")?.parse().map_err(|source| {
                        sqlx::Error::ColumnDecode {
                            index: "target".to_owned(),
                            source: Box::new(source),
                        }
                    })?,
                })
            }
        }

        impl FromRow<'_, $driver_row> for PublicHealthCheck {
            fn from_row(row: &$driver_row) -> sqlx::Result<Self> {
                serde_json::from_str(&$text(row, "config")?).map_err(|source| {
                    sqlx::Error::ColumnDecode {
                        index: "config".to_owned(),
                        source: Box::new(source),
                    }
                })
            }
        }
    };
}

native_backend_rows!(SqliteRow, SqliteRow::try_get::<String, _>);
native_backend_rows!(PgRow, PgRow::try_get::<String, _>);
native_backend_rows!(MySqlRow, MySqlRow::try_get_unchecked::<String, _>);

/// 校验主目标与附加目标的组合，配置变更和恢复监听共用此约束。
pub fn validate_native_backends(mapping: &Mapping, backends: &[NativeBackend]) -> Result<()> {
    if backends.is_empty() {
        return Ok(());
    }
    ensure!(
        mapping.port.is_some() && matches!(mapping.kind.as_str(), "tcp" | "udp"),
        "仅原生 TCP 和 UDP 映射支持多个目标"
    );
    ensure!(
        backends.len() <= MAX_EXTRA_BACKENDS,
        "原生映射最多配置 8 个目标"
    );
    let primary = provider::client_id(&mapping.provider)
        .map(uuid::Uuid::parse_str)
        .transpose()?;
    let mut seen = HashSet::with_capacity(backends.len() + 1);
    if let Ok(address) = mapping.target.parse::<SocketAddr>() {
        seen.insert((primary, address));
    }
    for backend in backends {
        tunnel_protocol::validate_target(backend.target)?;
        let device = provider::client_id(&backend.provider)
            .map(uuid::Uuid::parse_str)
            .transpose()?;
        ensure!(
            device.is_none() == primary.is_none(),
            "原生后端不能混用客户端和服务器直连"
        );
        ensure!(seen.insert((device, backend.target)), "原生映射目标重复");
    }
    Ok(())
}

/// 校验并规范原生后端健康检查配置
pub fn normalize_native_health(mapping: &Mapping, health: &mut PublicHealthCheck) -> Result<()> {
    ensure!(
        mapping.supports_native_health(),
        WebProxyError("原生健康检查需要独立的 TCP 或 UDP 入口")
    );
    ensure!(
        mapping.native_target_is_udp() == (health.kind == PublicHealthKind::Udp),
        WebProxyError("健康检查协议与原生业务目标不匹配")
    );
    health.normalize()
}

impl Database {
    /// 读取指定账号原生映射的额外后端及调度次序
    pub async fn native_route_backends(
        &self,
        owner: &str,
        path: &str,
    ) -> Result<Vec<NativeBackend>> {
        let statement = self.sql(
            "SELECT COALESCE(provider,'server') AS provider,target FROM native_route_backends WHERE owner=? AND path=? \
             ORDER BY member_order",
        );
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_all(pool)
                .await?
        }))
    }

    /// 读取该原生映射配置的健康检查参数
    pub async fn native_route_health(
        &self,
        owner: &str,
        path: &str,
    ) -> Result<Option<PublicHealthCheck>> {
        let statement = self.sql("SELECT config FROM native_route_health WHERE owner=? AND path=?");
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_optional(pool)
                .await?
        }))
    }

    /// 目标协议变更时保留已有探测配置，冲突时阻止提交，避免后台用错误协议探测。
    pub(crate) async fn check_native_health_in(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        mapping: &Mapping,
    ) -> Result<()> {
        let statement = self.sql("SELECT config FROM native_route_health WHERE owner=? AND path=?");
        let health: Option<PublicHealthCheck> = native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(&mapping.path)
                .fetch_optional(connection)
                .await?
        });
        if let Some(mut health) = health {
            normalize_native_health(mapping, &mut health)?;
        }
        Ok(())
    }

    /// 在同一事务内替换成员，并在写入时核对设备归属和角色。
    pub async fn save_native_route_backends(
        &self,
        operation: &Operation<'_>,
        mapping: &Mapping,
        backends: &[NativeBackend],
        health: Option<&PublicHealthCheck>,
    ) -> Result<()> {
        let owner = operation.owner;
        validate_native_backends(mapping, backends)?;
        let health = health
            .cloned()
            .map(|mut health| {
                normalize_native_health(mapping, &mut health)?;
                serde_json::to_string(&health).map_err(anyhow::Error::from)
            })
            .transpose()?;
        let add = self.sql(
            "INSERT INTO native_route_backends(owner,path,member_order,provider,target) \
             SELECT r.owner,r.path,?,?,? FROM native_routes r \
             WHERE r.owner=? AND r.path=? AND r.kind=? AND ( \
                (r.provider IS NULL AND ?=1) OR (r.provider IS NOT NULL AND ?=0 AND EXISTS \
                (SELECT 1 FROM client_owners o WHERE o.owner=r.owner AND o.client_id=?)))",
        );
        let mut tx = self.begin_native_write().await?;
        for backend in backends {
            if let Some(device) = provider::client_id(&backend.provider) {
                self.ensure_native_provider_in(&mut tx, device).await?;
            }
        }
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("DELETE FROM native_route_backends WHERE owner=? AND path=?"),
            ))
            .bind(owner)
            .bind(&mapping.path)
            .execute(&mut *connection)
            .await?;
            for (index, backend) in backends.iter().enumerate() {
                let device = provider::client_id(&backend.provider);
                let inserted = sqlx::query(sqlx::AssertSqlSafe(&*add))
                    .bind((index + 1) as i64)
                    .bind(device)
                    .bind(backend.target.to_string())
                    .bind(owner)
                    .bind(&mapping.path)
                    .bind(&mapping.kind)
                    .bind(i64::from(device.is_none()))
                    .bind(i64::from(device.is_none()))
                    .bind(device)
                    .execute(&mut *connection)
                    .await?;
                ensure!(inserted.rows_affected() == 1, "请选择本账号的提供端");
            }
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("DELETE FROM native_route_health WHERE owner=? AND path=?"),
            ))
            .bind(owner)
            .bind(&mapping.path)
            .execute(&mut *connection)
            .await?;
            if let Some(health) = health {
                let inserted = sqlx::query(sqlx::AssertSqlSafe(self.sql(
                    "INSERT INTO native_route_health(owner,path,config) \
                     SELECT owner,path,? FROM native_routes WHERE owner=? AND path=? AND kind=?",
                )))
                .bind(health)
                .bind(owner)
                .bind(&mapping.path)
                .bind(&mapping.kind)
                .execute(connection)
                .await?;
                ensure!(inserted.rows_affected() == 1, "原生映射已变化");
            }
        });
        self.supersede_pending_native_group(&mut tx, operation)
            .await?;
        self.append_configuration_event_native(
            &mut tx,
            operation,
            Phase::Persisted,
            "",
            "group_saved",
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

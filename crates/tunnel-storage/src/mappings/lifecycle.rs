//! 映射版本、提交决定与重试恢复共用同一条持久状态。

use crate::repository::{NativeTransaction, native_read, native_transaction};
use crate::{Database, Mapping};
use anyhow::{Result, ensure};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use tunnel_protocol::snapshot::Version;
use uuid::Uuid;

mod assignments;
mod receipts;
pub(crate) mod versions;
mod writes;
use crate::configuration_history::Phase;
pub use assignments::MappingAssignment;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS mapping_config_changes (
    owner VARCHAR(64) NOT NULL,
    path VARCHAR(128) NOT NULL,
    operation_id VARCHAR(36) NOT NULL UNIQUE,
    desired_revision BIGINT NOT NULL,
    applied_revision BIGINT NOT NULL,
    phase VARCHAR(16) NOT NULL,
    desired TEXT NOT NULL,
    attempt_at BIGINT NOT NULL,
    detail VARCHAR(64) NOT NULL,
    PRIMARY KEY(owner,path)
);
"#;

/// 映射操作的持久阶段，区分准备、提交、生效和失败
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChangePhase {
    Pending,
    Committed,
    Applied,
    Failed,
}

impl ChangePhase {
    /// 返回持久化和回执接口共用的阶段标识
    pub fn name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Committed => "committed",
            Self::Applied => "applied",
            Self::Failed => "failed",
        }
    }

    /// 判断当前阶段是否仍由下发任务推进
    pub fn active(self) -> bool {
        matches!(self, Self::Pending | Self::Committed)
    }
}

/// 一条映射变更的期望配置、提交阶段与最近应用版本
pub struct MappingChange {
    pub owner: String,
    pub version: Version,
    pub applied_revision: i64,
    pub phase: ChangePhase,
    pub desired: Mapping,
    pub detail: String,
}

const GET: &str = "SELECT * FROM mapping_config_changes WHERE owner=? AND path=?";

macro_rules! mapping_change_row {
    ($driver_row:ty, $text:expr) => {
        impl FromRow<'_, $driver_row> for MappingChange {
            fn from_row(value: &$driver_row) -> Result<Self, sqlx::Error> {
                let phase = match $text(value, "phase")?.as_str() {
                    "pending" => ChangePhase::Pending,
                    "committed" => ChangePhase::Committed,
                    "applied" => ChangePhase::Applied,
                    "failed" => ChangePhase::Failed,
                    _ => return Err(sqlx::Error::Protocol("映射配置状态无效".into())),
                };
                Ok(Self {
                    owner: $text(value, "owner")?,
                    version: Version {
                        operation_id: Uuid::parse_str(&$text(value, "operation_id")?)
                            .map_err(|error| sqlx::Error::Decode(Box::new(error)))?,
                        revision: value.try_get("desired_revision")?,
                    },
                    applied_revision: value.try_get("applied_revision")?,
                    phase,
                    desired: serde_json::from_str(&$text(value, "desired")?)
                        .map_err(|error| sqlx::Error::Decode(Box::new(error)))?,
                    detail: $text(value, "detail")?,
                })
            }
        }
    };
}

mapping_change_row!(SqliteRow, SqliteRow::try_get::<String, _>);
mapping_change_row!(PgRow, PgRow::try_get::<String, _>);
mapping_change_row!(MySqlRow, MySqlRow::try_get_unchecked::<String, _>);

impl Database {
    /// 读取已应用版本，无操作记录时基线为零
    pub async fn mapping_applied_revision(&self, owner: &str, path: &str) -> Result<i64> {
        Ok(native_read!(self, pool, {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(self.sql(
                "SELECT applied_revision FROM mapping_config_changes WHERE owner=? AND path=?",
            )))
            .bind(owner)
            .bind(path)
            .fetch_optional(pool)
            .await?
        })
        .unwrap_or_default())
    }

    /// 按账号和路径读取以当前操作为准的映射状态
    pub async fn mapping_change(&self, owner: &str, path: &str) -> Result<Option<MappingChange>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(GET)))
                .bind(owner)
                .bind(path)
                .fetch_optional(pool)
                .await?
        }))
    }

    /// 读取账号下仍存在映射实体的配置操作
    pub async fn mapping_changes(&self, owner: &str) -> Result<Vec<MappingChange>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT c.* FROM mapping_config_changes c WHERE c.owner=? AND \
             (EXISTS(SELECT 1 FROM native_routes n WHERE n.owner=c.owner AND n.path=c.path) \
             OR EXISTS(SELECT 1 FROM account_routes a WHERE a.owner=c.owner AND a.path=c.path)) \
             ORDER BY c.path",
            )))
            .bind(owner)
            .fetch_all(pool)
            .await?
        }))
    }

    /// 按账号及唯一操作编号回查当前配置操作
    pub async fn mapping_change_by_id(
        &self,
        owner: &str,
        id: Uuid,
    ) -> Result<Option<MappingChange>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT * FROM mapping_config_changes WHERE owner=? AND operation_id=?",
            )))
            .bind(owner)
            .bind(id.to_string())
            .fetch_optional(pool)
            .await?
        }))
    }

    /// 调用方持有映射写锁。直连在提交时写入实际路由，客户端模式等待确认。
    pub async fn queue_mapping_change(
        &self,
        owner: &str,
        expected: i64,
        desired: &Mapping,
    ) -> Result<Option<MappingChange>> {
        let mut tx = self.begin_native_write().await?;
        let change = self
            .queue_mapping_change_in(&mut tx, owner, Some(expected), desired, "update")
            .await?;
        tx.commit().await?;
        Ok(change)
    }

    /// 读取到期的待推进操作，每轮最多交给工作任务八条
    pub async fn due_mapping_changes(&self) -> Result<Vec<MappingChange>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
                "SELECT * FROM mapping_config_changes WHERE phase IN ('pending','committed') \
             AND attempt_at<=? ORDER BY attempt_at,operation_id LIMIT 8",
            )))
            .bind(tunnel_pki::now())
            .fetch_all(pool)
            .await?
        }))
    }

    /// 按操作编号和原阶段推进状态，将相应回执与状态修改一起提交
    pub async fn set_mapping_change_phase(
        &self,
        change: &MappingChange,
        from: ChangePhase,
        phase: ChangePhase,
        retry_after: i64,
        detail: &str,
        session: &str,
    ) -> Result<bool> {
        let mut tx = self.begin_native_write().await?;
        let updated = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE mapping_config_changes SET phase=?,attempt_at=?,detail=? \
             WHERE owner=? AND path=? AND operation_id=? AND phase=?",
            )))
            .bind(phase.name())
            .bind(tunnel_pki::now().saturating_add(retry_after))
            .bind(detail)
            .bind(&change.owner)
            .bind(&change.desired.path)
            .bind(change.version.operation_id.to_string())
            .bind(from.name())
            .execute(connection)
            .await?
            .rows_affected()
        });
        if updated != 1 {
            return Ok(false);
        }
        if from != phase {
            let (event, result) = match phase {
                ChangePhase::Committed => {
                    self.append_mapping_progress(&mut tx, change, Phase::Prepared, session, "")
                        .await?;
                    (Phase::Committed, "")
                }
                ChangePhase::Failed => (Phase::Failed, "prepare_not_accepted"),
                _ => anyhow::bail!("映射配置状态转移无效"),
            };
            self.append_mapping_progress(&mut tx, change, event, session, result)
                .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// 实际路由与生效回执在同一个事务落库。原生监听随后在写锁内发布。
    pub async fn apply_mapping_change(
        &self,
        change: &MappingChange,
        previous: &Mapping,
        session: &str,
    ) -> Result<()> {
        let desired = &change.desired;
        // 重启后可能直接恢复已提交的期望版本，发布前须重新核对入口策略。
        desired
            .validate_business_protocols()
            .map_err(anyhow::Error::msg)?;
        let mut tx = self.begin_native_write().await?;
        if desired.port.is_none() {
            self.lock_visitor_mapping(&mut tx, &change.owner, &desired.path)
                .await?;
        }
        let statement = self.sql(
            "UPDATE mapping_config_changes SET phase='applied',applied_revision=desired_revision,detail=''
             WHERE owner=? AND path=? AND operation_id=? AND phase='committed'",
        );
        let changed = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(&change.owner)
                .bind(&desired.path)
                .bind(change.version.operation_id.to_string())
                .execute(connection)
                .await?
                .rows_affected()
        });
        ensure!(changed == 1, "映射配置操作已变化");
        if previous != desired {
            if desired.port.is_some() {
                self.replace_native_mapping(&mut tx, &change.owner, desired)
                    .await?;
            } else {
                self.replace_mapping(&mut tx, &change.owner, desired)
                    .await?;
            }
        }
        self.append_mapping_progress(&mut tx, change, Phase::Applied, session, "")
            .await?;
        let action = self.mapping_operation_action(&mut tx, change).await?;
        if previous.provider != desired.provider {
            self.write_mapping_assignment(&mut tx, change, &previous.provider, &action, false)
                .await?;
        }
        self.write_mapping_assignment(&mut tx, change, &desired.provider, &action, true)
            .await?;
        if desired.port.is_none() {
            self.save_applied_mapping_version(&mut tx, change, &action)
                .await?;
            self.append_mapping_progress(&mut tx, change, Phase::PlatformApplied, "", "")
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// 在调用方事务中读取映射当前状态，以校验回执仍对应同一代次
    pub(crate) async fn mapping_change_in(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        path: &str,
    ) -> Result<Option<MappingChange>> {
        Ok(native_transaction!(tx, connection, {
            sqlx::query_as(sqlx::AssertSqlSafe(self.sql(GET)))
                .bind(owner)
                .bind(path)
                .fetch_optional(connection)
                .await?
        }))
    }

    async fn write_mapping_change(
        &self,
        tx: &mut NativeTransaction,
        change: &MappingChange,
    ) -> Result<()> {
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(
                self.sql("DELETE FROM mapping_config_changes WHERE owner=? AND path=?"),
            ))
            .bind(&change.owner)
            .bind(&change.desired.path)
            .execute(connection)
            .await?;
        });
        native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "INSERT INTO mapping_config_changes(owner,path,operation_id,desired_revision, \
             applied_revision,phase,desired,attempt_at,detail) VALUES(?,?,?,?,?,?,?,?,?)",
            )))
            .bind(&change.owner)
            .bind(&change.desired.path)
            .bind(change.version.operation_id.to_string())
            .bind(change.version.revision)
            .bind(change.applied_revision)
            .bind(change.phase.name())
            .bind(serde_json::to_string(&change.desired)?)
            .bind(tunnel_pki::now())
            .bind(&change.detail)
            .execute(connection)
            .await?;
        });
        Ok(())
    }
}

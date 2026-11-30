//! 映射版本、提交决定与重试恢复共用同一条持久状态。

use crate::{Database, Mapping, row};
use anyhow::{Result, ensure};
use sqlx::{Any, FromRow, Row, Transaction, any::AnyRow};
use tunnel_protocol::snapshot::Version;
use uuid::Uuid;

mod assignments;
mod receipts;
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChangePhase {
    Pending,
    Committed,
    Applied,
    Failed,
}

impl ChangePhase {
    pub fn name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Committed => "committed",
            Self::Applied => "applied",
            Self::Failed => "failed",
        }
    }

    pub fn active(self) -> bool {
        matches!(self, Self::Pending | Self::Committed)
    }
}

pub struct MappingChange {
    pub owner: String,
    pub version: Version,
    pub applied_revision: i64,
    pub phase: ChangePhase,
    pub desired: Mapping,
    pub detail: String,
}

const GET: &str = "SELECT * FROM mapping_config_changes WHERE owner=? AND path=?";

impl FromRow<'_, AnyRow> for MappingChange {
    fn from_row(value: &AnyRow) -> Result<Self, sqlx::Error> {
        let phase = match row::utf8(value, "phase")?.as_str() {
            "pending" => ChangePhase::Pending,
            "committed" => ChangePhase::Committed,
            "applied" => ChangePhase::Applied,
            "failed" => ChangePhase::Failed,
            _ => return Err(sqlx::Error::Protocol("映射配置状态无效".into())),
        };
        Ok(Self {
            owner: row::utf8(value, "owner")?,
            version: Version {
                operation_id: Uuid::parse_str(&row::utf8(value, "operation_id")?)
                    .map_err(|error| sqlx::Error::Decode(Box::new(error)))?,
                revision: value.try_get("desired_revision")?,
            },
            applied_revision: value.try_get("applied_revision")?,
            phase,
            desired: serde_json::from_str(&row::utf8(value, "desired")?)
                .map_err(|error| sqlx::Error::Decode(Box::new(error)))?,
            detail: row::utf8(value, "detail")?,
        })
    }
}

impl Database {
    pub async fn mapping_applied_revision(&self, owner: &str, path: &str) -> Result<i64> {
        Ok(sqlx::query_scalar::<_, i64>(
            &self.sql(
                "SELECT applied_revision FROM mapping_config_changes WHERE owner=? AND path=?",
            ),
        )
        .bind(owner)
        .bind(path)
        .fetch_optional(&self.pool)
        .await?
        .unwrap_or_default())
    }

    pub async fn mapping_change(&self, owner: &str, path: &str) -> Result<Option<MappingChange>> {
        Ok(sqlx::query_as(&self.sql(GET))
            .bind(owner)
            .bind(path)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn mapping_changes(&self, owner: &str) -> Result<Vec<MappingChange>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT c.* FROM mapping_config_changes c WHERE c.owner=? AND \
             (EXISTS(SELECT 1 FROM native_routes n WHERE n.owner=c.owner AND n.path=c.path) \
             OR EXISTS(SELECT 1 FROM account_routes a WHERE a.owner=c.owner AND a.path=c.path)) \
             ORDER BY c.path",
        ))
        .bind(owner)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn mapping_change_by_id(
        &self,
        owner: &str,
        id: Uuid,
    ) -> Result<Option<MappingChange>> {
        Ok(sqlx::query_as(
            &self.sql("SELECT * FROM mapping_config_changes WHERE owner=? AND operation_id=?"),
        )
        .bind(owner)
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?)
    }

    /// 调用方持有映射写锁。持久保存期望版本时不改变实际路由。
    pub async fn queue_mapping_change(
        &self,
        owner: &str,
        expected: i64,
        desired: &Mapping,
    ) -> Result<Option<MappingChange>> {
        let mut tx = self.pool.begin().await?;
        let previous = self
            .mapping_change_in(&mut tx, owner, &desired.path)
            .await?;
        let revision = previous.as_ref().map_or(0, |entry| entry.version.revision);
        if revision != expected || previous.as_ref().is_some_and(|entry| entry.phase.active()) {
            return Ok(None);
        }
        let version = Version {
            operation_id: Uuid::new_v4(),
            revision: revision
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("映射版本耗尽"))?,
        };
        let change = MappingChange {
            owner: owner.to_owned(),
            version,
            applied_revision: previous.as_ref().map_or(0, |entry| entry.applied_revision),
            phase: ChangePhase::Pending,
            desired: desired.clone(),
            detail: String::new(),
        };
        self.write_mapping_change(&mut tx, &change).await?;
        self.append_mapping_receipt(&mut tx, &change, "update", Phase::Persisted, "", "")
            .await?;
        tx.commit().await?;
        Ok(Some(change))
    }

    pub async fn due_mapping_changes(&self) -> Result<Vec<MappingChange>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT * FROM mapping_config_changes WHERE phase IN ('pending','committed') \
             AND attempt_at<=? ORDER BY attempt_at,operation_id LIMIT 8",
        ))
        .bind(tunnel_pki::now())
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn set_mapping_change_phase(
        &self,
        change: &MappingChange,
        from: ChangePhase,
        phase: ChangePhase,
        retry_after: i64,
        detail: &str,
        session: &str,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let updated = sqlx::query(&self.sql(
            "UPDATE mapping_config_changes SET phase=?,attempt_at=?,detail=? \
             WHERE owner=? AND path=? AND operation_id=? AND phase=?",
        ))
        .bind(phase.name())
        .bind(tunnel_pki::now().saturating_add(retry_after))
        .bind(detail)
        .bind(&change.owner)
        .bind(&change.desired.path)
        .bind(change.version.operation_id.to_string())
        .bind(from.name())
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            return Ok(false);
        }
        if from != phase {
            self.append_mapping_receipt(&mut tx, change, "update", Phase::Persisted, "", "resumed")
                .await?;
            let (event, result) = match phase {
                ChangePhase::Committed => {
                    self.append_mapping_receipt(
                        &mut tx,
                        change,
                        "update",
                        Phase::Prepared,
                        session,
                        "",
                    )
                    .await?;
                    (Phase::Committed, "")
                }
                ChangePhase::Failed => (Phase::Failed, "prepare_not_accepted"),
                _ => anyhow::bail!("映射配置状态转移无效"),
            };
            self.append_mapping_receipt(&mut tx, change, "update", event, session, result)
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
        let mut tx = self.pool.begin().await?;
        let desired = &change.desired;
        let changed = sqlx::query(&self.sql(
            "UPDATE mapping_config_changes SET phase='applied',applied_revision=desired_revision,detail='' \
             WHERE owner=? AND path=? AND operation_id=? AND phase='committed'",
        ))
        .bind(&change.owner)
        .bind(&desired.path)
        .bind(change.version.operation_id.to_string())
        .execute(&mut *tx)
        .await?;
        ensure!(changed.rows_affected() == 1, "映射配置操作已变化");
        if previous != desired {
            if desired.port.is_some() {
                self.replace_native_mapping(&mut tx, &change.owner, desired)
                    .await?;
            } else {
                self.replace_mapping(&mut tx, &change.owner, desired)
                    .await?;
            }
        }
        self.append_mapping_receipt(&mut tx, change, "update", Phase::Applied, session, "")
            .await?;
        if previous.provider != desired.provider {
            self.write_mapping_assignment(&mut tx, change, &previous.provider, "update", false)
                .await?;
        }
        self.write_mapping_assignment(&mut tx, change, &desired.provider, "update", true)
            .await?;
        if desired.port.is_none() {
            self.append_mapping_receipt(&mut tx, change, "update", Phase::PlatformApplied, "", "")
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub(super) async fn mapping_change_in(
        &self,
        tx: &mut Transaction<'_, Any>,
        owner: &str,
        path: &str,
    ) -> Result<Option<MappingChange>> {
        Ok(sqlx::query_as(&self.sql(GET))
            .bind(owner)
            .bind(path)
            .fetch_optional(&mut **tx)
            .await?)
    }

    async fn write_mapping_change(
        &self,
        tx: &mut Transaction<'_, Any>,
        change: &MappingChange,
    ) -> Result<()> {
        sqlx::query(&self.sql("DELETE FROM mapping_config_changes WHERE owner=? AND path=?"))
            .bind(&change.owner)
            .bind(&change.desired.path)
            .execute(&mut **tx)
            .await?;
        sqlx::query(&self.sql(
            "INSERT INTO mapping_config_changes(owner,path,operation_id,desired_revision, \
             applied_revision,phase,desired,attempt_at,detail) VALUES(?,?,?,?,?,?,?,?,?)",
        ))
        .bind(&change.owner)
        .bind(&change.desired.path)
        .bind(change.version.operation_id.to_string())
        .bind(change.version.revision)
        .bind(change.applied_revision)
        .bind(change.phase.name())
        .bind(serde_json::to_string(&change.desired)?)
        .bind(tunnel_pki::now())
        .bind(&change.detail)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}

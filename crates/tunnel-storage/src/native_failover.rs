//! 原生映射故障转移的持久化策略。

use crate::write_queue::Lane;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};
use std::net::SocketAddr;

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS native_route_failover (
    owner VARCHAR(40) NOT NULL,
    path VARCHAR(128) NOT NULL,
    config TEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner,path) REFERENCES native_routes(owner,path) ON DELETE CASCADE
);
"#;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailoverRole {
    #[default]
    Primary,
    Standby,
    Backup,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FailoverMember {
    pub provider: String,
    pub target: SocketAddr,
    #[serde(default)]
    pub role: FailoverRole,
    #[serde(default = "default_priority")]
    pub priority: u16,
    #[serde(default = "default_weight")]
    pub weight: u16,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeFailoverPolicy {
    pub threshold: u32,
    pub cooldown_secs: u32,
    pub members: Vec<FailoverMember>,
    pub revision: i64,
}

fn default_priority() -> u16 {
    100
}

fn default_weight() -> u16 {
    1
}

impl Default for NativeFailoverPolicy {
    fn default() -> Self {
        Self {
            threshold: 3,
            cooldown_secs: 10,
            members: Vec::new(),
            revision: 0,
        }
    }
}

impl NativeFailoverPolicy {
    pub fn validate(&self) -> Result<()> {
        ensure!((1..=100).contains(&self.threshold), "故障转移阈值无效");
        ensure!(
            (1..=86_400).contains(&self.cooldown_secs),
            "故障转移冷却时间无效"
        );
        ensure!(self.members.len() <= 8, "故障转移目标数量超限");
        for member in &self.members {
            ensure!(
                !member.provider.is_empty() && member.provider.len() <= 36,
                "故障转移提供端无效"
            );
            ensure!(member.target.port() != 0, "故障转移目标端口无效");
            ensure!(member.weight > 0, "故障转移权重无效");
        }
        ensure!(self.revision >= 0, "故障转移版本无效");
        Ok(())
    }

    pub fn member(&self, provider: &str, target: SocketAddr) -> Option<&FailoverMember> {
        self.members
            .iter()
            .find(|member| member.provider == provider && member.target == target)
    }
}

struct StoredPolicy {
    config: String,
    revision: i64,
    updated_at: i64,
}

macro_rules! rows {
    ($ty:ty) => {
        impl<'r> FromRow<'r, $ty> for StoredPolicy {
            fn from_row(row: &'r $ty) -> sqlx::Result<Self> {
                Ok(Self {
                    config: row.try_get("config")?,
                    revision: row.try_get("revision")?,
                    updated_at: row.try_get("updated_at")?,
                })
            }
        }
    };
}
rows!(SqliteRow);
rows!(PgRow);
rows!(MySqlRow);

impl crate::Database {
    pub async fn native_failover_policy(
        &self,
        owner: &str,
        path: &str,
    ) -> Result<NativeFailoverPolicy> {
        let sql = self.sql(
            "SELECT config,revision,updated_at FROM native_route_failover WHERE owner=? AND path=?",
        );
        let Some(row): Option<StoredPolicy> = crate::repository::native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(path)
                .fetch_optional(pool)
                .await?
        }) else {
            return Ok(NativeFailoverPolicy::default());
        };
        let mut policy: NativeFailoverPolicy = serde_json::from_str(&row.config)?;
        policy.revision = row.revision;
        let _ = row.updated_at;
        policy.validate()?;
        Ok(policy)
    }

    pub async fn save_native_failover_policy(
        &self,
        owner: &str,
        path: &str,
        mut policy: NativeFailoverPolicy,
        expected_revision: i64,
        updated_at: i64,
    ) -> Result<Option<NativeFailoverPolicy>> {
        policy.validate()?;
        let current = self.native_failover_policy(owner, path).await?;
        ensure!(
            current.revision == expected_revision,
            "故障转移策略版本已变化"
        );
        policy.revision = expected_revision.saturating_add(1).max(1);
        let config = serde_json::to_string(&policy)?;
        let mut tx = self.begin_native_write().await?;
        let operation: anyhow::Result<()> = crate::repository::native_transaction!(
            &mut tx,
            connection,
            {
                sqlx::query(sqlx::AssertSqlSafe(
                    self.sql("DELETE FROM native_route_failover WHERE owner=? AND path=?"),
                ))
                .bind(owner)
                .bind(path)
                .execute(&mut *connection)
                .await?;
                sqlx::query(sqlx::AssertSqlSafe(self.sql("INSERT INTO native_route_failover(owner,path,config,revision,updated_at) VALUES(?,?,?,?,?)")))
                .bind(owner).bind(path).bind(config).bind(policy.revision).bind(updated_at)
                .execute(&mut *connection).await?;
                Ok(())
            }
        );
        operation?;
        tx.commit().await?;
        Ok(Some(policy))
    }

    pub async fn delete_native_failover_policy(&self, owner: &str, path: &str) -> Result<bool> {
        let sql = self.sql("DELETE FROM native_route_failover WHERE owner=? AND path=?");
        crate::repository::native_write!(self, Lane::Management, connection, {
            Ok(sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(path)
                .execute(connection)
                .await?
                .rows_affected()
                == 1)
        })
    }
}

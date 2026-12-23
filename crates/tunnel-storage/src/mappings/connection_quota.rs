//! 原生映射的并发连接与来源配额持久化。

use crate::{Database, write_queue::Lane};
use anyhow::{Result, ensure};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};

const SELECT: &str = "SELECT * FROM native_route_connection_quota WHERE owner=? AND path=?";
const INSERT: &str = "INSERT INTO native_route_connection_quota(owner,path,max_connections,max_sources,aggregate_ipv6_64,revision) VALUES(?,?,?,?,?,1)";
const UPDATE: &str = "UPDATE native_route_connection_quota SET max_connections=?,max_sources=?,aggregate_ipv6_64=?,revision=revision+1 WHERE owner=? AND path=? AND revision=?";

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS native_route_connection_quota (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL,
    max_connections BIGINT NOT NULL CHECK(max_connections BETWEEN 1 AND 1000000),
    max_sources BIGINT NOT NULL CHECK(max_sources BETWEEN 1 AND 1000000),
    aggregate_ipv6_64 BIGINT NOT NULL CHECK(aggregate_ipv6_64 IN (0,1)),
    revision BIGINT NOT NULL CHECK(revision>0),
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner,path) REFERENCES native_routes(owner,path) ON DELETE CASCADE
);
"#;

/// 原生入口的并发连接和来源聚合策略。
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionQuotaPolicy {
    pub max_connections: u32,
    pub max_sources: u32,
    pub aggregate_ipv6_64: bool,
    pub revision: i64,
}

impl Default for ConnectionQuotaPolicy {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            max_sources: 128,
            aggregate_ipv6_64: true,
            revision: 0,
        }
    }
}

impl ConnectionQuotaPolicy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=1_000_000).contains(&self.max_connections),
            "连接总量配额无效"
        );
        ensure!(
            (1..=self.max_connections).contains(&self.max_sources),
            "来源配额无效"
        );
        ensure!((0..i64::MAX).contains(&self.revision), "配额版本无效");
        Ok(())
    }
}

fn unsigned(value: i64, column: &str) -> sqlx::Result<u32> {
    u32::try_from(value).map_err(|source| sqlx::Error::ColumnDecode {
        index: column.to_owned(),
        source: Box::new(source),
    })
}

macro_rules! quota_rows {
    ($row:ty) => {
        impl FromRow<'_, $row> for ConnectionQuotaPolicy {
            fn from_row(row: &$row) -> sqlx::Result<Self> {
                Ok(Self {
                    max_connections: unsigned(row.try_get("max_connections")?, "max_connections")?,
                    max_sources: unsigned(row.try_get("max_sources")?, "max_sources")?,
                    aggregate_ipv6_64: row.try_get::<i64, _>("aggregate_ipv6_64")? != 0,
                    revision: row.try_get("revision")?,
                })
            }
        }
    };
}

quota_rows!(SqliteRow);
quota_rows!(PgRow);
quota_rows!(MySqlRow);

impl Database {
    /// 缺少显式记录时返回安全的默认策略，不创建隐含的数据库行。
    pub async fn connection_quota(&self, owner: &str, path: &str) -> Result<ConnectionQuotaPolicy> {
        let statement = self.sql(SELECT);
        Ok(crate::repository::native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_optional(pool)
                .await?
                .unwrap_or_default()
        }))
    }

    /// 通过版本条件写入策略，避免旧页面覆盖新配置。
    pub async fn save_connection_quota(
        &self,
        owner: &str,
        path: &str,
        policy: ConnectionQuotaPolicy,
    ) -> Result<Option<ConnectionQuotaPolicy>> {
        policy.validate()?;
        let insert = self.sql(INSERT);
        let update = self.sql(UPDATE);
        let select = self.sql(SELECT);
        crate::repository::native_write_transaction!(self, Lane::Management, connection, {
            let changed = if policy.revision == 0 {
                sqlx::query(sqlx::AssertSqlSafe(&*insert))
                    .bind(owner)
                    .bind(path)
                    .bind(i64::from(policy.max_connections))
                    .bind(i64::from(policy.max_sources))
                    .bind(i64::from(policy.aggregate_ipv6_64))
                    .execute(&mut *connection)
                    .await?
            } else {
                sqlx::query(sqlx::AssertSqlSafe(&*update))
                    .bind(i64::from(policy.max_connections))
                    .bind(i64::from(policy.max_sources))
                    .bind(i64::from(policy.aggregate_ipv6_64))
                    .bind(owner)
                    .bind(path)
                    .bind(policy.revision)
                    .execute(&mut *connection)
                    .await?
            };
            if changed.rows_affected() != 1 {
                return Ok(None);
            }
            Ok(Some(
                sqlx::query_as(sqlx::AssertSqlSafe(&*select))
                    .bind(owner)
                    .bind(path)
                    .fetch_one(connection)
                    .await?,
            ))
        })
    }
}

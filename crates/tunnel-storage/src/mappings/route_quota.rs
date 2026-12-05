//! 映射硬配额先持久化预留，再向网关分配可转发字节

use crate::{
    Database,
    repository::{native_read, native_write, native_write_transaction},
    write_queue::Lane,
};
use anyhow::{Result, ensure};
use sqlx::{FromRow, Row, mysql::MySqlRow, postgres::PgRow, sqlite::SqliteRow};

const SELECT: &str = "SELECT * FROM route_quotas WHERE owner=? AND path=?";
const INSERT: &str =
    "INSERT INTO route_quotas(owner,path,ingress_limit,egress_limit,relay_after,revision)
    VALUES(?,?,?,?,?,1)";
const UPDATE: &str =
    "UPDATE route_quotas SET ingress_limit=?,egress_limit=?,relay_after=?,revision=revision+1
    WHERE owner=? AND path=? AND revision=?";

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS route_quotas (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL,
    ingress_limit BIGINT NOT NULL CHECK(ingress_limit>=-1),
    egress_limit BIGINT NOT NULL CHECK(egress_limit>=-1),
    ingress_reserved BIGINT NOT NULL DEFAULT 0 CHECK(ingress_reserved>=0),
    egress_reserved BIGINT NOT NULL DEFAULT 0 CHECK(egress_reserved>=0),
    relay_after BIGINT NOT NULL CHECK(relay_after>=0),
    revision BIGINT NOT NULL CHECK(revision>0),
    PRIMARY KEY(owner,path),
    FOREIGN KEY(owner) REFERENCES accounts(username) ON DELETE CASCADE
);
"#;

/// 方向按公网访问者与内网业务划分
#[derive(Clone, Copy)]
pub enum QuotaDirection {
    Ingress,
    Egress,
}

/// 负一表示此方向无限制，累计预留跨改配和重启保留
pub struct RouteQuotaRow {
    pub owner: String,
    pub path: String,
    pub ingress_limit: i64,
    pub egress_limit: i64,
    pub ingress_reserved: i64,
    pub egress_reserved: i64,
    pub relay_after: i64,
    pub revision: i64,
}

macro_rules! quota_row {
    ($row:ty, $get_text:ident) => {
        impl FromRow<'_, $row> for RouteQuotaRow {
            fn from_row(row: &$row) -> sqlx::Result<Self> {
                Ok(Self {
                    owner: row.$get_text("owner")?,
                    path: row.$get_text("path")?,
                    ingress_limit: row.try_get("ingress_limit")?,
                    egress_limit: row.try_get("egress_limit")?,
                    ingress_reserved: row.try_get("ingress_reserved")?,
                    egress_reserved: row.try_get("egress_reserved")?,
                    relay_after: row.try_get("relay_after")?,
                    revision: row.try_get("revision")?,
                })
            }
        }
    };
}

quota_row!(SqliteRow, try_get);
quota_row!(PgRow, try_get);
quota_row!(MySqlRow, try_get_unchecked);

impl Database {
    /// 读取账号与映射对应的持久额度设置，缺少记录时返回空值
    pub async fn route_quota(&self, owner: &str, path: &str) -> Result<Option<RouteQuotaRow>> {
        let statement = self.sql(SELECT);
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(path)
                .fetch_optional(pool)
                .await?
        }))
    }

    /// 写入前比对版本，策略更新绝不清零已预留额度
    pub async fn save_route_quota(
        &self,
        owner: &str,
        path: &str,
        ingress: i64,
        egress: i64,
        revision: i64,
        relay_after: i64,
    ) -> Result<Option<RouteQuotaRow>> {
        ensure!(
            ingress >= -1 && egress >= -1 && (0..i64::MAX).contains(&revision),
            "配额或版本无效"
        );
        let insert = self.sql(INSERT);
        let update = self.sql(UPDATE);
        let select = self.sql(SELECT);
        let result = native_write_transaction!(self, Lane::Management, connection, {
            let changed = if revision == 0 {
                sqlx::query(sqlx::AssertSqlSafe(&*insert))
                    .bind(owner)
                    .bind(path)
                    .bind(ingress)
                    .bind(egress)
                    .bind(relay_after)
                    .execute(&mut *connection)
                    .await?
            } else {
                sqlx::query(sqlx::AssertSqlSafe(&*update))
                    .bind(ingress)
                    .bind(egress)
                    .bind(relay_after)
                    .bind(owner)
                    .bind(path)
                    .bind(revision)
                    .execute(&mut *connection)
                    .await?
            };
            if changed.rows_affected() != 1 {
                return Ok(None);
            }
            let stored = sqlx::query_as(sqlx::AssertSqlSafe(&*select))
                .bind(owner)
                .bind(path)
                .fetch_one(connection)
                .await?;
            Ok(Some(stored))
        });
        match result {
            Err(error)
                if revision == 0
                    && matches!(
                        error.downcast_ref::<sqlx::Error>(),
                        Some(sqlx::Error::Database(source)) if source.is_unique_violation()
                    ) =>
            {
                // 并行首次创建由唯一键裁决，三库统一返回版本冲突。
                Ok(None)
            }
            other => other,
        }
    }

    /// 配额余量和策略版本由同一条条件写入检查，避免并发扣款突破上限
    pub async fn reserve_route_quota(
        &self,
        owner: &str,
        path: &str,
        revision: i64,
        direction: QuotaDirection,
        amount: i64,
    ) -> Result<bool> {
        ensure!(amount > 0, "预留额度必须为正数");
        let sql = match direction {
            QuotaDirection::Ingress => {
                "UPDATE route_quotas SET ingress_reserved=ingress_reserved+? \
                 WHERE owner=? AND path=? AND revision=? AND ingress_limit>=0 \
                 AND ingress_reserved<=ingress_limit-?"
            }
            QuotaDirection::Egress => {
                "UPDATE route_quotas SET egress_reserved=egress_reserved+? \
                 WHERE owner=? AND path=? AND revision=? AND egress_limit>=0 \
                 AND egress_reserved<=egress_limit-?"
            }
        };
        let statement = self.sql(sql);
        native_write!(self, Lane::Traffic, connection, {
            let changed = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(amount)
                .bind(owner)
                .bind(path)
                .bind(revision)
                .bind(amount)
                .execute(connection)
                .await?;
            Ok(changed.rows_affected() == 1)
        })
    }

    /// 监听开放前按游标恢复已启用的配额
    pub async fn route_quota_page(&self, owner: &str, path: &str) -> Result<Vec<RouteQuotaRow>> {
        let statement = self.sql(
            "SELECT * FROM route_quotas WHERE (ingress_limit>=0 OR egress_limit>=0) \
             AND (owner>? OR (owner=? AND path>?)) ORDER BY owner,path LIMIT 128",
        );
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .bind(owner)
                .bind(path)
                .fetch_all(pool)
                .await?
        }))
    }
}

//! 映射硬配额先持久化预留，再向网关分配可转发字节

use crate::{Backend, Database};
use anyhow::{Result, ensure};
use sqlx::FromRow;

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
#[derive(FromRow)]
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

impl Database {
    pub async fn route_quota(&self, owner: &str, path: &str) -> Result<Option<RouteQuotaRow>> {
        Ok(
            sqlx::query_as(&self.sql("SELECT * FROM route_quotas WHERE owner=? AND path=?"))
                .bind(owner)
                .bind(path)
                .fetch_optional(self.read_pool())
                .await?,
        )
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
        let changed = if revision == 0 {
            let sql = match self.backend {
                Backend::Mysql => {
                    "INSERT INTO route_quotas(owner,path,ingress_limit,egress_limit,relay_after,revision) \
                     VALUES(?,?,?,?,?,1) ON DUPLICATE KEY UPDATE revision=revision"
                }
                _ => {
                    "INSERT INTO route_quotas(owner,path,ingress_limit,egress_limit,relay_after,revision) \
                     VALUES(?,?,?,?,?,1) ON CONFLICT(owner,path) DO NOTHING"
                }
            };
            if self.route_quota(owner, path).await?.is_some() {
                return Ok(None);
            }
            sqlx::query(&self.sql(sql))
                .bind(owner)
                .bind(path)
                .bind(ingress)
                .bind(egress)
                .bind(relay_after)
                .execute(&mut *self.write_connection().await?)
                .await?
        } else {
            sqlx::query(&self.sql(
                "UPDATE route_quotas SET ingress_limit=?,egress_limit=?,relay_after=?,revision=revision+1 \
                 WHERE owner=? AND path=? AND revision=?",
            ))
            .bind(ingress)
            .bind(egress)
            .bind(relay_after)
            .bind(owner)
            .bind(path)
            .bind(revision)
            .execute(&mut *self.write_connection().await?)
            .await?
        };
        if changed.rows_affected() != 1 {
            return Ok(None);
        }
        self.route_quota(owner, path).await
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
        let changed = sqlx::query(&self.sql(sql))
            .bind(amount)
            .bind(owner)
            .bind(path)
            .bind(revision)
            .bind(amount)
            .execute(&mut *self.traffic_connection().await?)
            .await?;
        Ok(changed.rows_affected() == 1)
    }

    /// 监听开放前按游标恢复已启用的配额
    pub async fn route_quota_page(&self, owner: &str, path: &str) -> Result<Vec<RouteQuotaRow>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT * FROM route_quotas WHERE (ingress_limit>=0 OR egress_limit>=0) \
             AND (owner>? OR (owner=? AND path>?)) ORDER BY owner,path LIMIT 128",
        ))
        .bind(owner)
        .bind(owner)
        .bind(path)
        .fetch_all(self.read_pool())
        .await?)
    }
}

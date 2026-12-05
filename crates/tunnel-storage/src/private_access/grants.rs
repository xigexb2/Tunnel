//! 私有映射的定时授权保留撤销状态，过期后也禁止回落到长期授权

use crate::{
    Backend, Database,
    repository::{native_read, native_transaction, native_write},
    write_queue::Lane,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tunnel_protocol::validate_path;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS private_access_grants (
    owner VARCHAR(40) NOT NULL, path VARCHAR(128) NOT NULL, visitor VARCHAR(36) NOT NULL,
    starts_at BIGINT NOT NULL, expires_at BIGINT NOT NULL,
    revoked BIGINT NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
    PRIMARY KEY(owner,path,visitor),
    FOREIGN KEY(owner,path) REFERENCES account_routes(owner,path) ON DELETE CASCADE,
    FOREIGN KEY(visitor) REFERENCES clients(id)
);
"#;

const MAX_DURATION: i64 = 7 * 24 * 3600;
const MAX_DELAY: i64 = 30 * 24 * 3600;

/// 限定时段授权的映射路径及访问设备
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantTarget {
    pub path: String,
    pub device: String,
}

/// 签发定时授权的请求，开始和到期均以 Unix 秒表示
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateGrantInput {
    pub target: GrantTarget,
    pub starts_at: i64,
    pub expires_at: i64,
}

/// 持久化的定时授权窗口及撤销状态，过期后继续保留其限制
#[derive(Serialize)]
pub struct PrivateGrant {
    pub device: String,
    pub starts_at: i64,
    pub expires_at: i64,
    revoked: i64,
}

impl PrivateGrant {
    /// 按给定 Unix 秒计算当前阶段，同一比较中优先处理撤销状态
    pub fn status(&self, now: i64) -> &'static str {
        if self.revoked != 0 {
            "revoked"
        } else if now >= self.expires_at {
            "expired"
        } else if now < self.starts_at {
            "scheduled"
        } else {
            "active"
        }
    }
}

impl Database {
    /// 在账号及映射范围内读取定时授权，按设备排序并限制返回数量
    pub async fn private_grants(&self, owner: &str, path: &str) -> Result<Vec<PrivateGrant>> {
        validate_path(path)?;
        let sql = self.sql(
            "SELECT visitor AS device,starts_at,expires_at,revoked FROM private_access_grants \
             WHERE owner=? AND path=? ORDER BY visitor LIMIT 500",
        );
        Ok(native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(path)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| {
                    Ok(PrivateGrant {
                        device: row.try_get_unchecked(0)?,
                        starts_at: row.try_get(1)?,
                        expires_at: row.try_get(2)?,
                        revoked: row.try_get(3)?,
                    })
                })
                .collect::<sqlx::Result<_>>()?
        }))
    }

    /// 由管理面在映射写锁下签发，并在释放锁之前撤回该设备的旧连接
    pub async fn save_private_grant(
        &self,
        owner: &str,
        input: &PrivateGrantInput,
        now: i64,
    ) -> Result<bool> {
        validate_path(&input.target.path)?;
        ensure!(
            input.starts_at >= now.saturating_sub(60)
                && input.starts_at <= now.saturating_add(MAX_DELAY)
                && input.expires_at > now
                && (1..=MAX_DURATION).contains(&input.expires_at.saturating_sub(input.starts_at)),
            "授权须在未来 30 天内开始且有效期为 1 秒至 7 天"
        );
        let mut tx = self.begin_native_write().await?;
        self.lock_visitor_mapping(&mut tx, owner, &input.target.path)
            .await?;
        let eligible = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "SELECT 1 FROM account_routes r \
             JOIN visitor_access a ON a.owner=r.owner AND a.path=r.path \
             JOIN client_owners o ON o.owner=r.owner AND o.client_id=a.visitor \
             WHERE r.owner=? AND r.path=? AND a.visitor=? AND r.kind IN ('stcp','sudp','xtcp') \
               AND r.provider<>a.visitor AND a.enabled=1 \
               AND NOT EXISTS(SELECT 1 FROM device_revocations v WHERE v.device=a.visitor)",
            )))
            .bind(owner)
            .bind(&input.target.path)
            .bind(&input.target.device)
            .fetch_optional(connection)
            .await?
            .is_some()
        });
        if !eligible {
            return Ok(false);
        }
        let sql = self.sql(match self.backend {
            Backend::Mysql => "INSERT INTO private_access_grants(owner,path,visitor,starts_at,expires_at,revoked) \
                VALUES(?,?,?,?,?,0) ON DUPLICATE KEY UPDATE starts_at=VALUES(starts_at), \
                expires_at=VALUES(expires_at),revoked=0",
            Backend::Sqlite | Backend::Postgres => "INSERT INTO private_access_grants(owner,path,visitor,starts_at,expires_at,revoked) \
                VALUES(?,?,?,?,?,0) ON CONFLICT(owner,path,visitor) DO UPDATE SET \
                starts_at=excluded.starts_at,expires_at=excluded.expires_at,revoked=0",
        });
        native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(&input.target.path)
                .bind(&input.target.device)
                .bind(input.starts_at)
                .bind(input.expires_at)
                .execute(connection)
                .await?;
        });
        tx.commit().await?;
        Ok(true)
    }

    /// 标记仍可撤销的授权，调用方须在提交后结束相关连接
    pub async fn revoke_private_grant(&self, owner: &str, target: &GrantTarget) -> Result<bool> {
        validate_path(&target.path)?;
        let sql = self.sql(
            "UPDATE private_access_grants SET revoked=1 WHERE owner=? AND path=? AND visitor=? AND revoked=0",
        );
        native_write!(self, Lane::Management, connection, {
            Ok(sqlx::query(sqlx::AssertSqlSafe(&*sql))
                .bind(owner)
                .bind(&target.path)
                .bind(&target.device)
                .execute(connection)
                .await?
                .rows_affected()
                != 0)
        })
    }
}

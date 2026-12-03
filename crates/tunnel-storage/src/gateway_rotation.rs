//! 网关轮换记录仅保存叶证书代次与操作状态

pub mod material;
mod rows;

use super::{
    Backend, Database,
    repository::{NativeTransaction, native_read, native_transaction, native_write},
    write_queue::Lane,
};
use anyhow::Result;
use serde::Serialize;
use sqlx::{FromRow, Row};
use tunnel_pki::now;
use uuid::Uuid;

pub(super) const GATEWAY_ROTATION_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS gateway_rotation_policy (
    id BIGINT PRIMARY KEY, enabled BIGINT NOT NULL CHECK(enabled IN (0,1)),
    interval_secs BIGINT NOT NULL CHECK(interval_secs BETWEEN 3600 AND 43200),
    version BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS gateway_rotation_operations (
    id VARCHAR(36) PRIMARY KEY,
    expected_generation VARCHAR(64) NOT NULL, generation VARCHAR(64),
    trigger_kind VARCHAR(12) NOT NULL, actor VARCHAR(40) NOT NULL,
    action VARCHAR(8) NOT NULL, status VARCHAR(20) NOT NULL,
    requested_at BIGINT NOT NULL, updated_at BIGINT NOT NULL,
    error VARCHAR(80)
);
CREATE TABLE IF NOT EXISTS gateway_rotation_requests (
    actor VARCHAR(40) NOT NULL, idempotency_key VARCHAR(80) NOT NULL,
    operation_id VARCHAR(36) NOT NULL,
    PRIMARY KEY(actor,idempotency_key),
    FOREIGN KEY(operation_id) REFERENCES gateway_rotation_operations(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS gateway_leaf_health (
    id BIGINT PRIMARY KEY, expires_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS gateway_leaf_last_outcome (
    id BIGINT PRIMARY KEY, failed BIGINT NOT NULL, updated_at BIGINT NOT NULL
);
"#;

const DEFAULT_ROTATION_INTERVAL: i64 = 6 * 3600;

#[derive(FromRow)]
pub struct GatewayRotationPolicy {
    pub enabled: i64,
    pub interval_secs: i64,
    pub version: i64,
}

#[derive(Serialize)]
pub struct GatewayRotationOperation {
    pub id: String,
    pub expected_generation: String,
    pub generation: Option<String>,
    #[serde(rename = "trigger")]
    pub trigger_kind: String,
    pub actor: String,
    pub action: String,
    pub status: String,
    pub requested_at: i64,
    pub updated_at: i64,
    pub error: Option<String>,
}

const ACTIVE: &str = "SELECT * FROM gateway_rotation_operations WHERE status IN ('queued','preparing','verifying','activating') ORDER BY requested_at,id LIMIT 1";

/// 单资源事务锁保证活动轮换的查询和插入不会并发穿越
async fn serialize(db: &Database) -> Result<NativeTransaction> {
    let mut tx = db.begin_native_write().await?;
    native_transaction!(&mut tx, connection, {
        sqlx::query("UPDATE gateway_rotation_policy SET version=version WHERE id=1")
            .execute(connection)
            .await?;
    });
    Ok(tx)
}

impl Database {
    pub async fn publish_gateway_leaf_health(&self, expires_at: i64) -> Result<()> {
        let query = match self.backend {
            Backend::Mysql => {
                "INSERT INTO gateway_leaf_health(id,expires_at) VALUES(1,?) ON DUPLICATE KEY UPDATE expires_at=VALUES(expires_at)"
            }
            _ => {
                "INSERT INTO gateway_leaf_health(id,expires_at) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET expires_at=excluded.expires_at"
            }
        };
        native_write!(self, Lane::Management, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(query)))
                .bind(expires_at)
                .execute(connection)
                .await?;
            Ok(())
        })?;
        Ok(())
    }

    /// 返回当前叶证书到期时间及最新终态失败标记，后续成功可恢复告警
    pub async fn gateway_leaf_health(&self) -> Result<Option<(i64, bool)>> {
        let health = native_read!(self, pool, {
            sqlx::query_as::<_, (i64, Option<i64>, Option<i64>)>(
                "SELECT h.expires_at,o.failed,o.updated_at FROM gateway_leaf_health h
                 LEFT JOIN gateway_leaf_last_outcome o ON o.id=h.id WHERE h.id=1",
            )
            .fetch_optional(pool)
            .await?
        });
        Ok(health.map(|(expires_at, failed, updated_at)| {
            let recent_failure = failed
                .zip(updated_at)
                .is_some_and(|(failed, updated_at)| failed != 0 && updated_at >= now() - 86400);
            (expires_at, recent_failure)
        }))
    }

    pub async fn seed_gateway_rotation(&self) -> Result<()> {
        let query = match self.backend {
            Backend::Mysql => {
                "INSERT INTO gateway_rotation_policy(id,enabled,interval_secs,version) VALUES(1,1,?,1) ON DUPLICATE KEY UPDATE id=id"
            }
            _ => {
                "INSERT INTO gateway_rotation_policy(id,enabled,interval_secs,version) VALUES(1,1,?,1) ON CONFLICT(id) DO NOTHING"
            }
        };
        native_write!(self, Lane::Management, connection, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql(query)))
                .bind(DEFAULT_ROTATION_INTERVAL)
                .execute(&mut *connection)
                .await?;
            // 版本为 1 的旧默认行尚未由用户保存，已有设置通过版本号保留。
            sqlx::query(sqlx::AssertSqlSafe(self.sql(
                "UPDATE gateway_rotation_policy SET interval_secs=?,version=version+1 WHERE id=1 AND enabled=1 AND interval_secs=43200 AND version=1",
            )))
            .bind(DEFAULT_ROTATION_INTERVAL)
            .execute(connection)
            .await?;
            Ok(())
        })?;
        Ok(())
    }

    pub async fn gateway_rotation_policy(&self) -> Result<GatewayRotationPolicy> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(
                "SELECT enabled,interval_secs,version FROM gateway_rotation_policy WHERE id=1",
            )
            .fetch_one(pool)
            .await?
        }))
    }

    pub async fn set_gateway_rotation_policy(
        &self,
        enabled: bool,
        interval: i64,
        version: i64,
    ) -> Result<bool> {
        Ok(native_write!(self, Lane::Management, connection, {
            Ok(sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE gateway_rotation_policy SET enabled=?,interval_secs=?,version=version+1 WHERE id=1 AND version=?")))
            .bind(i64::from(enabled)).bind(interval).bind(version).execute(connection).await?.rows_affected())
        })? == 1)
    }

    pub async fn gateway_rotation_operations(&self) -> Result<Vec<GatewayRotationOperation>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(
            "SELECT * FROM gateway_rotation_operations ORDER BY requested_at DESC,id DESC LIMIT 50",
        )
        .fetch_all(pool)
        .await?
        }))
    }

    pub async fn gateway_rotation_operation(
        &self,
        id: &str,
    ) -> Result<Option<GatewayRotationOperation>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(sqlx::AssertSqlSafe(
                self.sql("SELECT * FROM gateway_rotation_operations WHERE id=?"),
            ))
            .bind(id)
            .fetch_optional(pool)
            .await?
        }))
    }

    pub async fn active_gateway_rotation(&self) -> Result<Option<GatewayRotationOperation>> {
        Ok(native_read!(self, pool, {
            sqlx::query_as(ACTIVE).fetch_optional(pool).await?
        }))
    }

    /// 同一调用者的幂等键只关联原轮换意图，自动与手动可合并相同意图
    pub async fn queue_gateway_rotation(
        &self,
        expected: &str,
        current: &str,
        action: &str,
        request: (&str, &str),
        policy_version: Option<i64>,
    ) -> Result<Option<String>> {
        let (actor, key) = request;
        let mut tx = serialize(self).await?;
        let id = native_transaction!(&mut tx, connection, {
            let previous: Option<GatewayRotationOperation> = sqlx::query_as(sqlx::AssertSqlSafe(self.sql(
            "SELECT o.* FROM gateway_rotation_requests r JOIN gateway_rotation_operations o ON o.id=r.operation_id WHERE r.actor=? AND r.idempotency_key=?",
        ))).bind(actor).bind(key).fetch_optional(&mut *connection).await?;
            if let Some(operation) = previous {
                return Ok((operation.expected_generation == expected
                    && operation.action == action)
                    .then_some(operation.id));
            }
            if current != expected {
                return Ok(None);
            }
            if let Some(version) = policy_version {
                let policy: GatewayRotationPolicy = sqlx::query_as(
                    "SELECT enabled,interval_secs,version FROM gateway_rotation_policy WHERE id=1",
                )
                .fetch_one(&mut *connection)
                .await?;
                if policy.enabled == 0 || policy.version != version {
                    return Ok(None);
                }
            }
            let pending: Option<GatewayRotationOperation> = sqlx::query_as(ACTIVE)
                .fetch_optional(&mut *connection)
                .await?;
            let id = if let Some(operation) = pending {
                if operation.expected_generation != expected || operation.action != action {
                    return Ok(None);
                }
                operation.id
            } else {
                let id = Uuid::new_v4().to_string();
                let time = now();
                sqlx::query(sqlx::AssertSqlSafe(self.sql("INSERT INTO gateway_rotation_operations(id,expected_generation,trigger_kind,actor,action,status,requested_at,updated_at) VALUES(?,?,?,?,?,'queued',?,?)")))
                .bind(&id).bind(expected).bind(if policy_version.is_some() { "automatic" } else { "manual" })
                .bind(actor).bind(action).bind(time).bind(time).execute(&mut *connection).await?;
                id
            };
            sqlx::query(sqlx::AssertSqlSafe(self.sql("INSERT INTO gateway_rotation_requests(actor,idempotency_key,operation_id) VALUES(?,?,?)")))
            .bind(actor).bind(key).bind(&id).execute(&mut *connection).await?;
            id
        });
        tx.commit().await?;
        Ok(Some(id))
    }

    pub async fn advance_gateway_rotation(
        &self,
        id: &str,
        from: &str,
        to: &str,
        generation: Option<&str>,
        error: Option<&str>,
    ) -> Result<bool> {
        let now = now();
        let update = self.sql("UPDATE gateway_rotation_operations SET status=?,generation=COALESCE(?,generation),error=?,updated_at=? WHERE id=? AND status=?");
        macro_rules! update_rotation {
            ($connection:expr) => {
                sqlx::query(sqlx::AssertSqlSafe(&*update))
                    .bind(to)
                    .bind(generation)
                    .bind(error)
                    .bind(now)
                    .bind(id)
                    .bind(from)
                    .execute($connection)
                    .await?
                    .rows_affected()
                    == 1
            };
        }
        if !matches!(to, "succeeded" | "failed" | "needs_attention") {
            return native_write!(self, Lane::Management, connection, {
                Ok(update_rotation!(connection))
            });
        }
        let mut tx = self.begin_native_write().await?;
        let updated = native_transaction!(&mut tx, connection, { update_rotation!(connection) });
        if updated {
            // 结果和状态同一事务写入，避免同一秒内连续重试时按 UUID 猜测先后
            let outcome = match self.backend {
                Backend::Mysql => {
                    "INSERT INTO gateway_leaf_last_outcome(id,failed,updated_at) VALUES(1,?,?) ON DUPLICATE KEY UPDATE failed=VALUES(failed),updated_at=VALUES(updated_at)"
                }
                _ => {
                    "INSERT INTO gateway_leaf_last_outcome(id,failed,updated_at) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET failed=excluded.failed,updated_at=excluded.updated_at"
                }
            };
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(self.sql(outcome)))
                    .bind(i64::from(to != "succeeded"))
                    .bind(now)
                    .execute(connection)
                    .await?;
            });
        }
        tx.commit().await?;
        Ok(updated)
    }

    /// 进入激活后文件和监听端可能已切换，只允许激活协调器继续处理
    pub async fn cancel_gateway_rotation(&self, id: &str) -> Result<bool> {
        Ok(native_write!(self, Lane::Management, connection, {
            Ok(sqlx::query(sqlx::AssertSqlSafe(self.sql("UPDATE gateway_rotation_operations SET status='cancelled',updated_at=? WHERE id=? AND status IN ('queued','preparing','verifying')")))
            .bind(now()).bind(id).execute(connection).await?.rows_affected())
        })? == 1)
    }

    /// 每轮清理一小批终态操作，从操作时间起保留九十天的审计和幂等记录
    pub async fn trim_gateway_rotations(&self, before: i64) -> Result<()> {
        let ids: Vec<String> = native_read!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(self.sql("SELECT id FROM gateway_rotation_operations WHERE requested_at<? AND status IN ('succeeded','failed','cancelled','needs_attention') LIMIT 64")))
                .bind(before)
                .fetch_all(pool)
                .await?
                .into_iter()
                .map(|row| row.try_get_unchecked("id"))
                .collect::<sqlx::Result<_>>()?
        });
        if ids.is_empty() {
            return Ok(());
        }
        let mut tx = self.begin_native_write().await?;
        for id in ids {
            native_transaction!(&mut tx, connection, {
                sqlx::query(sqlx::AssertSqlSafe(
                    self.sql("DELETE FROM gateway_rotation_operations WHERE id=?"),
                ))
                .bind(&id)
                .execute(connection)
                .await?;
            });
        }
        tx.commit().await?;
        Ok(())
    }
}

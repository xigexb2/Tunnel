//! 选举使用独立保留的原生连接池，业务围栏使用另一个连接池。

use super::{
    GATEWAY_LEASE_DURATION, GatewayElection, GatewayLease, active_condition, clock, parameter,
    sessions,
};
use crate::Backend;
use anyhow::{Context, Result, ensure};
use sqlx::{Acquire, MySqlPool, PgPool};

/// 与业务池隔离的选举连接，候选尚未获得业务租约时也可使用
#[derive(Clone)]
pub(crate) enum ElectionPool {
    Postgres(PgPool),
    Mysql(MySqlPool),
}

macro_rules! dispatch {
    ($election:expr, $pool:ident, $query:expr) => {
        match &$election.pool {
            ElectionPool::Postgres($pool) => $query,
            ElectionPool::Mysql($pool) => $query,
        }
    };
}

impl ElectionPool {
    /// 检查选举连接可用并返回驱动类型
    pub(super) async fn initialize(&self) -> Result<Backend> {
        match self {
            Self::Postgres(pool) => {
                sqlx::query(
                    "INSERT INTO gateway_runtime_lease(slot,instance_id,generation,expires_at_ms) \
                    VALUES(1,'',0,0) ON CONFLICT(slot) DO NOTHING",
                )
                .execute(pool)
                .await
                .context("初始化 PostgreSQL 网关租约失败")?;
                Ok(Backend::Postgres)
            }
            Self::Mysql(pool) => {
                sqlx::query(
                    "INSERT INTO gateway_runtime_lease(slot,instance_id,generation,expires_at_ms) \
                    VALUES(1,'',0,0) ON DUPLICATE KEY UPDATE slot=slot",
                )
                .execute(pool)
                .await
                .context("初始化 MySQL 网关租约失败")?;
                Ok(Backend::Mysql)
            }
        }
    }
}

impl GatewayElection {
    /// 等待旧业务会话释放后，以数据库时钟和更高代次接管。
    pub async fn claim(&self) -> Result<Option<GatewayLease>> {
        let now = clock(self.backend);
        let duration = GATEWAY_LEASE_DURATION.as_millis();
        let instance = parameter(self.backend, 1);
        let expired = format!(
            "SELECT generation FROM gateway_runtime_lease WHERE slot=1 AND expires_at_ms<={now}"
        );
        let claim = format!(
            "UPDATE gateway_runtime_lease SET instance_id={instance},generation=generation+1, \
             expires_at_ms={now}+{duration} WHERE slot=1 AND expires_at_ms<={now}"
        );
        dispatch!(self, pool, {
            let available = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(&*expired))
                .fetch_optional(pool)
                .await
                .context("读取网关租约失败")?;
            if available.is_none() {
                return Ok(None);
            }
            let mut connection = pool.acquire().await?;
            // 接管处理持有的命名锁必须随物理连接关闭释放。
            connection.close_on_drop();
            let mut transaction = connection.begin().await?;
            if !sessions::can_take_over(&mut *transaction, self.backend).await? {
                return Ok(None);
            }
            let changed = sqlx::query(sqlx::AssertSqlSafe(&*claim))
                .bind(&self.instance_id)
                .execute(&mut *transaction)
                .await?;
            if changed.rows_affected() == 0 {
                return Ok(None);
            }
            let generation =
                sqlx::query_scalar("SELECT generation FROM gateway_runtime_lease WHERE slot=1")
                    .fetch_one(&mut *transaction)
                    .await?;
            transaction.commit().await.context("提交网关接管失败")?;
            Ok(Some(GatewayLease {
                generation,
                instance_id: self.instance_id.clone(),
            }))
        })
    }

    /// 仅允许仍持有有效租约的同一实例续租。
    pub async fn renew(&self, lease: &GatewayLease) -> Result<bool> {
        ensure!(lease.instance_id == self.instance_id, "网关租约实例不匹配");
        let now = clock(self.backend);
        let duration = GATEWAY_LEASE_DURATION.as_millis();
        let condition = active_condition(self.backend);
        let statement = format!(
            "UPDATE gateway_runtime_lease SET expires_at_ms={now}+{duration} WHERE {condition}"
        );
        dispatch!(self, pool, {
            let changed = sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(&lease.instance_id)
                .bind(lease.generation)
                .execute(pool)
                .await
                .context("续租网关运行权失败")?;
            Ok(changed.rows_affected() == 1)
        })
    }

    /// 排空业务后，在通过运行围栏的连接上提前结束本代租约。
    pub async fn release(&self, lease: &GatewayLease) -> Result<()> {
        ensure!(lease.instance_id == self.instance_id, "网关租约实例不匹配");
        let condition = active_condition(self.backend);
        let statement =
            format!("UPDATE gateway_runtime_lease SET expires_at_ms=0 WHERE {condition}");
        dispatch!(self, pool, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(&lease.instance_id)
                .bind(lease.generation)
                .execute(pool)
                .await
                .context("释放网关运行权失败")?;
            Ok(())
        })
    }
}

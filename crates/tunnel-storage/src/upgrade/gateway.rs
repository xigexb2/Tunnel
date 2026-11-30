//! 共享数据库协调单活动网关，业务连接与取得的租约代次绑定

pub(crate) mod sessions;

use super::fence;
use crate::{Backend, Database};
use anyhow::{Context, Result, ensure};
use sqlx::{AnyConnection, AnyPool, Connection, any::AnyPoolOptions};
use std::time::Duration;
use uuid::Uuid;

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS gateway_runtime_lease (
    slot BIGINT PRIMARY KEY CHECK(slot=1),
    instance_id VARCHAR(36) NOT NULL,
    generation BIGINT NOT NULL,
    expires_at_ms BIGINT NOT NULL
);
"#;

/// 以数据库时钟计算的租约上限
pub const GATEWAY_LEASE_DURATION: Duration = Duration::from_secs(12);
const RUNTIME_CONNECTIONS: u32 = 8;

/// 仅供网关选举与续租使用的连接池
#[derive(Clone)]
pub struct GatewayElection {
    pool: AnyPool,
    backend: Backend,
    instance_id: String,
}

/// 某一次运行实例的租约，重启以后生成新的实例标识和代次
#[derive(Clone)]
pub struct GatewayLease {
    generation: i64,
    instance_id: String,
}

impl Database {
    /// 共享数据库的所有服务端都从同一租约入口启动
    pub async fn gateway_election(&self) -> Result<Option<GatewayElection>> {
        let sql = match self.backend {
            Backend::Sqlite => return Ok(None),
            Backend::Postgres => {
                "INSERT INTO gateway_runtime_lease(slot,instance_id,generation,expires_at_ms) \
                 VALUES(1,'',0,0) ON CONFLICT(slot) DO NOTHING"
            }
            Backend::Mysql => {
                "INSERT INTO gateway_runtime_lease(slot,instance_id,generation,expires_at_ms) \
                 VALUES(1,'',0,0) ON DUPLICATE KEY UPDATE slot=slot"
            }
        };
        sqlx::query(sql)
            .execute(&self.pool)
            .await
            .context("初始化网关租约记录失败")?;
        Ok(Some(GatewayElection {
            pool: self.pool.clone(),
            backend: self.backend,
            instance_id: Uuid::new_v4().to_string(),
        }))
    }

    /// 业务 SQL 从带有围栏的会话执行，候选可继续使用原连接池续租
    pub async fn enter_gateway(&mut self, lease: &GatewayLease) -> Result<()> {
        self.repository.enter_gateway(lease);
        let backend = self.backend;
        let lease = lease.clone();
        self.pool = AnyPoolOptions::new()
            .max_connections(RUNTIME_CONNECTIONS - crate::repository::EXTERNAL_CONNECTIONS)
            .acquire_timeout(Duration::from_secs(4))
            .idle_timeout(Duration::from_secs(5))
            .after_connect(move |connection, _| {
                let lease = lease.clone();
                Box::pin(async move {
                    fence::enter_runtime(connection, backend)
                        .await
                        .map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
                    super::transfer::ensure_startable(connection)
                        .await
                        .map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
                    super::maintenance::recovery::ensure_inactive(connection)
                        .await
                        .map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
                    sessions::enter(connection, backend, &lease)
                        .await
                        .map_err(|error| sqlx::Error::Protocol(error.to_string()))
                })
            })
            .connect_with((*self.pool.connect_options()).clone())
            .await
            .context("建立受网关租约约束的数据库会话失败")?;
        Ok(())
    }
}

impl GatewayElection {
    /// 等待租约到期与旧业务会话释放后，再以唯一更高代次接管
    pub async fn claim(&self) -> Result<Option<GatewayLease>> {
        let now = clock(self.backend);
        let expired = format!(
            "SELECT generation FROM gateway_runtime_lease WHERE slot=1 AND expires_at_ms<={now}"
        );
        let available = sqlx::query_scalar::<_, i64>(&expired)
            .fetch_optional(&self.pool)
            .await
            .context("读取网关租约失败")?;
        if available.is_none() {
            return Ok(None);
        }

        let mut connection = self.pool.acquire().await?;
        // MySQL 的接管门锁随会话关闭释放，无论提交、取消或出错都不进入连接池
        connection.close_on_drop();
        let mut transaction = connection.begin().await?;
        if !sessions::can_take_over(&mut transaction, self.backend).await? {
            return Ok(None);
        }
        let duration = GATEWAY_LEASE_DURATION.as_millis();
        let id = parameter(self.backend, 1);
        let claim = format!(
            "UPDATE gateway_runtime_lease SET instance_id={id},generation=generation+1, \
             expires_at_ms={now}+{duration} WHERE slot=1 AND expires_at_ms<={now}"
        );
        let changed = sqlx::query(&claim)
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
    }

    /// 续租仅允许本实例在上一代租约仍有效时完成
    pub async fn renew(&self, lease: &GatewayLease) -> Result<bool> {
        ensure!(lease.instance_id == self.instance_id, "网关租约实例不匹配");
        let now = clock(self.backend);
        let duration = GATEWAY_LEASE_DURATION.as_millis();
        let condition = active_condition(self.backend);
        let sql = format!(
            "UPDATE gateway_runtime_lease SET expires_at_ms={now}+{duration} WHERE {condition}"
        );
        let changed = sqlx::query(&sql)
            .bind(&lease.instance_id)
            .bind(lease.generation)
            .execute(&self.pool)
            .await
            .context("续租网关运行权失败")?;
        Ok(changed.rows_affected() == 1)
    }

    /// 服务进程排空并关闭业务任务后，可提前结束本代租约
    pub async fn release(&self, lease: &GatewayLease) -> Result<()> {
        ensure!(lease.instance_id == self.instance_id, "网关租约实例不匹配");
        // 原运行时已经退出，新会话继续遵守迁移锁与数据库版本约束
        let mut connection = AnyConnection::connect_with(&self.pool.connect_options()).await?;
        fence::enter_runtime(&mut connection, self.backend).await?;
        let condition = active_condition(self.backend);
        let sql = format!("UPDATE gateway_runtime_lease SET expires_at_ms=0 WHERE {condition}");
        sqlx::query(&sql)
            .bind(&lease.instance_id)
            .bind(lease.generation)
            .execute(&mut connection)
            .await
            .context("释放网关运行权失败")?;
        connection.close().await?;
        Ok(())
    }
}

impl GatewayLease {
    pub fn generation(&self) -> i64 {
        self.generation
    }
}

fn parameter(backend: Backend, index: usize) -> &'static str {
    match (backend, index) {
        (Backend::Postgres, 1) => "$1",
        (Backend::Postgres, _) => "$2",
        _ => "?",
    }
}

fn clock(backend: Backend) -> &'static str {
    match backend {
        Backend::Postgres => "FLOOR(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT",
        Backend::Mysql => "(TIMESTAMPDIFF(MICROSECOND,'1970-01-01',UTC_TIMESTAMP(3)) DIV 1000)",
        Backend::Sqlite => unreachable!("SQLite 使用本地数据卷锁"),
    }
}

fn active_condition(backend: Backend) -> String {
    let instance = parameter(backend, 1);
    let generation = parameter(backend, 2);
    let now = clock(backend);
    format!("slot=1 AND instance_id={instance} AND generation={generation} AND expires_at_ms>{now}")
}

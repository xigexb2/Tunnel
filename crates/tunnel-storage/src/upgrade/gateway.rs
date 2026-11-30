//! 共享数据库协调单活动网关，业务连接与取得的租约代次绑定

mod driver;
pub(crate) mod sessions;

pub(crate) use driver::ElectionPool;

use super::fence;
use crate::{Backend, Database};
use anyhow::{Context, Result};
use sqlx::any::AnyPoolOptions;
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
    pool: ElectionPool,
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
        let Some(pool) = self.repository.election_pool() else {
            return Ok(None);
        };
        let backend = pool.initialize().await?;
        Ok(Some(GatewayElection {
            pool,
            backend,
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

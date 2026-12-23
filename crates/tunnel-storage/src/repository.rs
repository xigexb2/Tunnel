//! 业务仓储按启动后端使用原生连接，在同一会话内执行围栏检查与实际 SQL。

mod accounts;
mod bootstrap;
pub use bootstrap::{DEVICE_KEY_SECRET, MANAGED_MATERIAL_NAMESPACE};
mod native;
mod port_groups;
pub(crate) mod port_pool;
pub use port_pool::PortPoolFilter;
pub(super) mod protocol_catalog;
mod session;
mod transaction;
pub(super) use native::{native_read, native_write, native_write_transaction};
pub(crate) use transaction::{DriverTransaction, NativeTransaction, native_transaction};

use crate::{
    Backend,
    database::{VERIFY_SQLITE_SESSION, gateway_owner::GatewayOwner},
};
use anyhow::{Context, Result};
use sqlx::{
    MySqlPool, PgPool, SqlitePool,
    mysql::{MySqlConnectOptions, MySqlPoolOptions},
    postgres::{PgConnectOptions, PgPoolOptions},
    sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteSynchronous},
};
use std::time::Duration;

const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(8);
// 避免五秒级回收导致 MySQL 连接频繁重建，并给慢查询留出完整的回收窗口。
const RUNTIME_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MYSQL_MAX_LIFETIME: Duration = Duration::from_secs(10 * 60);
pub(super) const EXTERNAL_CONNECTIONS: u32 = 8;
const SQLITE_READ_CONNECTIONS: u32 = 4;

pub(crate) fn keyword_pattern(keyword: &str) -> String {
    let mut pattern = String::with_capacity(keyword.len() + 2);
    pattern.push('%');
    for ch in keyword.chars().flat_map(char::to_lowercase) {
        if matches!(ch, '%' | '_' | '!') {
            pattern.push('!');
        }
        pattern.push(ch);
    }
    pattern.push('%');
    pattern
}

pub(super) enum Repository {
    Sqlite(SqliteRepository),
    Postgres(PostgresRepository),
    Mysql(MySqlRepository),
}

pub(super) enum NativePool<'a> {
    Sqlite(&'a SqlitePool),
    Postgres(&'a PgPool),
    Mysql(&'a MySqlPool),
}

pub(super) struct SqliteRepository {
    read: SqlitePool,
    write: SqlitePool,
}

pub(super) struct PostgresRepository {
    pool: PgPool,
}

pub(super) struct MySqlRepository {
    pool: MySqlPool,
}

impl Repository {
    pub(super) fn read(&self) -> NativePool<'_> {
        match self {
            Self::Sqlite(repository) => NativePool::Sqlite(&repository.read),
            Self::Postgres(repository) => NativePool::Postgres(&repository.pool),
            Self::Mysql(repository) => NativePool::Mysql(&repository.pool),
        }
    }

    pub(super) fn write(&self) -> NativePool<'_> {
        match self {
            Self::Sqlite(repository) => NativePool::Sqlite(&repository.write),
            _ => self.read(),
        }
    }

    /// 配置仓储物理连接的准入检查，网关连接还须校验初始运行权。
    pub(super) fn open(url: &str, backend: Backend, owner: Option<GatewayOwner>) -> Result<Self> {
        match backend {
            Backend::Sqlite => {
                let options = url
                    .parse::<SqliteConnectOptions>()
                    .context("SQLite 仓储连接参数无效")?
                    .foreign_keys(true)
                    .busy_timeout(Duration::from_secs(5))
                    .synchronous(SqliteSynchronous::Full);
                let read = sqlite_pool(
                    SQLITE_READ_CONNECTIONS,
                    options.clone().read_only(true).create_if_missing(false),
                );
                let write = sqlite_pool(1, options);
                Ok(Self::Sqlite(SqliteRepository { read, write }))
            }
            Backend::Postgres => {
                let options = url.parse().context("PostgreSQL 仓储连接参数无效")?;
                let pool = postgres_pool(options, owner);
                Ok(Self::Postgres(PostgresRepository { pool }))
            }
            Backend::Mysql => {
                let options = url.parse().context("MySQL 仓储连接参数无效")?;
                let pool = mysql_pool(options, owner);
                Ok(Self::Mysql(MySqlRepository { pool }))
            }
        }
    }

    pub(super) async fn verify_write_session(&self) -> sqlx::Result<()> {
        match self.write() {
            NativePool::Sqlite(pool) => drop(pool.acquire().await?),
            NativePool::Postgres(pool) => drop(pool.acquire().await?),
            NativePool::Mysql(pool) => drop(pool.acquire().await?),
        }
        Ok(())
    }
}

fn sqlite_pool(max_connections: u32, options: SqliteConnectOptions) -> SqlitePool {
    SqlitePoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .idle_timeout(RUNTIME_IDLE_TIMEOUT)
        .after_connect(|connection, _| {
            Box::pin(async move {
                let valid: i64 = sqlx::query_scalar(VERIFY_SQLITE_SESSION)
                    .fetch_one(connection)
                    .await?;
                if valid != 1 {
                    return Err(sqlx::Error::Protocol("SQLite 连接参数校验失败".into()));
                }
                Ok(())
            })
        })
        .connect_lazy_with(options)
}

/// PostgreSQL 物理连接加入维护栅栏，网关连接同时登记到运行权守卫。
fn postgres_pool(options: PgConnectOptions, owner: Option<GatewayOwner>) -> PgPool {
    PgPoolOptions::new()
        .max_connections(EXTERNAL_CONNECTIONS)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .idle_timeout(RUNTIME_IDLE_TIMEOUT)
        .after_connect(move |connection, _| {
            let owner = owner.clone();
            Box::pin(
                async move { session::check(connection, Backend::Postgres, owner.as_ref()).await },
            )
        })
        .connect_lazy_with(options)
}

/// MySQL 物理连接加入维护栅栏，网关连接同时登记到运行权守卫。
fn mysql_pool(options: MySqlConnectOptions, owner: Option<GatewayOwner>) -> MySqlPool {
    MySqlPoolOptions::new()
        .max_connections(EXTERNAL_CONNECTIONS)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .idle_timeout(RUNTIME_IDLE_TIMEOUT)
        .max_lifetime(MYSQL_MAX_LIFETIME)
        .after_connect(move |connection, _| {
            let owner = owner.clone();
            Box::pin(
                async move { session::check(connection, Backend::Mysql, owner.as_ref()).await },
            )
        })
        .connect_lazy_with(options)
}

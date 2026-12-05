//! 业务仓储按启动后端使用原生连接，在同一会话内执行围栏检查与实际 SQL。

mod accounts;
mod bootstrap;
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
    Backend, GatewayLease,
    database::{VERIFY_SQLITE_SESSION, gateway::ElectionPool},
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
const RUNTIME_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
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
    options: PgConnectOptions,
    pool: PgPool,
}

pub(super) struct MySqlRepository {
    options: MySqlConnectOptions,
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

    pub(super) fn open(url: &str, backend: Backend) -> Result<Self> {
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
                let pool = postgres_pool(&options, None, EXTERNAL_CONNECTIONS);
                Ok(Self::Postgres(PostgresRepository { options, pool }))
            }
            Backend::Mysql => {
                let options = url.parse().context("MySQL 仓储连接参数无效")?;
                let pool = mysql_pool(&options, None, EXTERNAL_CONNECTIONS);
                Ok(Self::Mysql(MySqlRepository { options, pool }))
            }
        }
    }

    pub(super) fn enter_gateway(&mut self, lease: &GatewayLease) {
        match self {
            Self::Sqlite(_) => {}
            Self::Postgres(repository) => {
                repository.pool = postgres_pool(
                    &repository.options,
                    Some(lease.clone()),
                    EXTERNAL_CONNECTIONS,
                );
            }
            Self::Mysql(repository) => {
                repository.pool = mysql_pool(
                    &repository.options,
                    Some(lease.clone()),
                    EXTERNAL_CONNECTIONS,
                );
            }
        }
    }

    pub(super) fn election_pool(&self) -> Option<ElectionPool> {
        match self {
            Self::Sqlite(_) => None,
            Self::Postgres(repository) => Some(ElectionPool::Postgres(postgres_pool(
                &repository.options,
                None,
                1,
            ))),
            Self::Mysql(repository) => Some(ElectionPool::Mysql(mysql_pool(
                &repository.options,
                None,
                1,
            ))),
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

fn postgres_pool(
    options: &PgConnectOptions,
    lease: Option<GatewayLease>,
    max_connections: u32,
) -> PgPool {
    let timeout = external_timeout(&lease);
    PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(timeout)
        .idle_timeout(RUNTIME_IDLE_TIMEOUT)
        .after_connect(move |connection, _| {
            let lease = lease.clone();
            Box::pin(
                async move { session::check(connection, Backend::Postgres, lease.as_ref()).await },
            )
        })
        .connect_lazy_with(options.clone())
}

fn mysql_pool(
    options: &MySqlConnectOptions,
    lease: Option<GatewayLease>,
    max_connections: u32,
) -> MySqlPool {
    let timeout = external_timeout(&lease);
    MySqlPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(timeout)
        .idle_timeout(RUNTIME_IDLE_TIMEOUT)
        .after_connect(move |connection, _| {
            let lease = lease.clone();
            Box::pin(
                async move { session::check(connection, Backend::Mysql, lease.as_ref()).await },
            )
        })
        .connect_lazy_with(options.clone())
}

fn external_timeout(lease: &Option<GatewayLease>) -> Duration {
    if lease.is_some() {
        Duration::from_secs(4)
    } else {
        ACQUIRE_TIMEOUT
    }
}

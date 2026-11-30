//! 数据库入口在业务连接池开放前检查版本并执行内置迁移。

mod audit_width;
mod catalog;
pub(crate) mod connection;
pub(crate) mod fence;
pub(crate) mod gateway;
mod indexes;
pub(crate) mod ledger;
pub mod maintenance;
mod native_ports;
pub mod transfer;

use crate::{Backend, Database};
use anyhow::{Context, Result, ensure};
use sqlx::any::{AnyConnectOptions, AnyPoolOptions};
use sqlx::{AnyConnection, Connection};
use std::{path::Path, time::Duration};

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(8);

impl Database {
    /// 打开 SQLite，管理命令可与同版本服务共享数据卷。
    pub async fn open_sqlite(url: &str, dir: &Path) -> Result<Self> {
        Self::open_versioned(url, Backend::Sqlite, Some(dir)).await
    }

    /// 打开 PostgreSQL 或 MySQL，外部会话各自持有运行期数据库锁。
    pub async fn open_external(url: &str, backend: Backend) -> Result<Self> {
        ensure!(
            !matches!(backend, Backend::Sqlite),
            "必须提供 SQLite 数据目录"
        );
        Self::open_versioned(url, backend, None).await
    }

    async fn open_versioned(url: &str, backend: Backend, dir: Option<&Path>) -> Result<Self> {
        let options: AnyConnectOptions = url.parse().context("数据库连接参数无效")?;
        let sqlite = match dir {
            Some(dir) => Some(fence::SqliteLocks::open(dir).await?),
            None => None,
        };
        let mut connection =
            tokio::time::timeout(CONNECTION_TIMEOUT, AnyConnection::connect_with(&options))
                .await
                .context("连接数据库超时")?
                .context("连接数据库失败")?;
        configure_session(&mut connection, backend).await?;
        fence::lock_migration_gate(&mut connection, backend).await?;
        let version = ledger::inspect(&mut connection, backend).await?;
        if version.has_recovery_fence {
            maintenance::recovery::ensure_inactive(&mut connection).await?;
        }
        let restore_wal =
            sqlite.is_some() && sqlite_journal_mode(&mut connection, false).await? != "wal";
        let upgrade = !version.complete();
        let sqlite_exclusive = sqlite.is_some() && (upgrade || restore_wal);
        if upgrade || restore_wal {
            configure_migration(&mut connection, backend).await?;
            fence::lock_schema(&mut connection, backend, sqlite.as_ref()).await?;
        }
        if restore_wal {
            ensure!(
                sqlite_journal_mode(&mut connection, true).await? == "wal",
                "SQLite 未能启用 WAL"
            );
        }
        if upgrade {
            ledger::upgrade(&mut connection, backend, version).await?;
        }
        transfer::ensure_startable(&mut connection).await?;
        maintenance::recovery::ensure_inactive(&mut connection).await?;
        if let Some(sqlite) = &sqlite {
            sqlite.enter_runtime(sqlite_exclusive)?;
        }
        // 关闭迁移会话立即释放外部数据库的会话锁；新建业务会话自行验证版本。
        connection.close().await.context("关闭数据库迁移会话失败")?;
        let sqlite_read_pool = if sqlite.is_some() {
            let mut read_options = options.clone();
            read_options.database_url.set_query(Some("mode=ro"));
            let read_pool = AnyPoolOptions::new()
                .max_connections(4 - crate::repository::SQLITE_READ_CONNECTIONS)
                .acquire_timeout(CONNECTION_TIMEOUT)
                .after_connect(|connection, _| {
                    Box::pin(configure_session(connection, Backend::Sqlite))
                })
                .connect_with(read_options)
                .await
                .context("打开 SQLite 只读连接池失败")?;
            Some(read_pool)
        } else {
            None
        };
        let pool = AnyPoolOptions::new()
            .max_connections(if sqlite.is_some() { 1 } else { 8 })
            .min_connections(1)
            .acquire_timeout(CONNECTION_TIMEOUT)
            .after_connect(move |connection, _| {
                Box::pin(async move {
                    configure_session(connection, backend).await?;
                    if !matches!(backend, Backend::Sqlite) {
                        fence::enter_runtime(connection, backend)
                            .await
                            .map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
                        transfer::ensure_startable(connection)
                            .await
                            .map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
                        maintenance::recovery::ensure_inactive(connection)
                            .await
                            .map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
                    }
                    Ok(())
                })
            })
            .connect_with(options)
            .await
            .context("打开受版本约束的业务数据库连接失败")?;
        let database = Self {
            pool,
            sqlite_read_pool,
            sqlite_writer: sqlite.as_ref().map(|_| Default::default()),
            sqlite_checkpoint: sqlite
                .as_ref()
                .map(|_| maintenance::checkpoint::Checkpoint::open(url))
                .transpose()?,
            backend,
            repository: crate::repository::Repository::open(url, backend)?,
            _sqlite_runtime_lock: sqlite.map(fence::SqliteLocks::into_runtime),
        };
        database.seed_gateway_rotation().await?;
        for attempt in 0..3 {
            match database.seed_port_resources().await {
                Ok(()) => break,
                Err(error) if attempt < 2 && is_unique_violation(&error) => {
                    // 同版本启动可能分别观察到两个内置资源尚未提交，重读后补全。
                }
                Err(error) => return Err(error),
            }
        }
        database.seed_notifications().await?;
        Ok(database)
    }
}

async fn sqlite_journal_mode(connection: &mut AnyConnection, enable_wal: bool) -> Result<String> {
    let query = if enable_wal {
        "PRAGMA journal_mode=WAL"
    } else {
        "PRAGMA journal_mode"
    };
    sqlx::query_scalar(query)
        .fetch_one(connection)
        .await
        .context("读取 SQLite 日志模式失败")
}

fn is_unique_violation(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<sqlx::Error>()
        .and_then(sqlx::Error::as_database_error)
        .is_some_and(|error| error.is_unique_violation())
}

async fn configure_migration(connection: &mut AnyConnection, backend: Backend) -> Result<()> {
    let statement = match backend {
        Backend::Sqlite => return Ok(()),
        Backend::Postgres => "SET lock_timeout='5s'",
        Backend::Mysql => "SET SESSION lock_wait_timeout=5",
    };
    sqlx::query(statement)
        .execute(connection)
        .await
        .context("设置数据库结构锁超时失败")?;
    Ok(())
}

pub(crate) const VERIFY_SQLITE_SESSION: &str =
    "SELECT CAST(b.timeout=5000 AND f.foreign_keys=1 AND s.synchronous=2 AS BIGINT)
     FROM pragma_busy_timeout() b,pragma_foreign_keys() f,pragma_synchronous() s";

async fn configure_session(connection: &mut AnyConnection, backend: Backend) -> sqlx::Result<()> {
    if matches!(backend, Backend::Sqlite) {
        for statement in [
            "PRAGMA busy_timeout=5000",
            "PRAGMA synchronous=FULL",
            "PRAGMA foreign_keys=ON",
        ] {
            sqlx::query(statement).execute(&mut *connection).await?;
        }
        let verified: i64 = sqlx::query_scalar(VERIFY_SQLITE_SESSION)
            .fetch_one(connection)
            .await?;
        if verified != 1 {
            return Err(sqlx::Error::Protocol("SQLite 连接参数校验失败".into()));
        }
    }
    Ok(())
}

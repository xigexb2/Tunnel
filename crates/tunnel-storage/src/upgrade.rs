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
use connection::{MigrationConnection, configure_migration};
use std::path::Path;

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
        let sqlite = match dir {
            Some(dir) => Some(fence::SqliteLocks::open(dir).await?),
            None => None,
        };
        let mut connection = MigrationConnection::connect(url, backend).await?;
        fence::lock_migration_gate(&mut connection, backend).await?;
        let version = ledger::inspect(&mut connection, backend).await?;
        if version.has_recovery_fence {
            maintenance::recovery::ensure_inactive(&mut connection).await?;
        }
        let restore_wal = sqlite.is_some() && connection.sqlite_journal_mode(false).await? != "wal";
        let upgrade = !version.complete();
        let sqlite_exclusive = sqlite.is_some() && (upgrade || restore_wal);
        if upgrade || restore_wal {
            configure_migration(&mut connection, backend).await?;
            fence::lock_schema(&mut connection, backend, sqlite.as_ref()).await?;
        }
        if restore_wal {
            ensure!(
                connection.sqlite_journal_mode(true).await? == "wal",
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
        let repository = crate::repository::Repository::open(url, backend)?;
        repository
            .verify_write_session()
            .await
            .context("打开受版本约束的业务数据库连接失败")?;
        let database = Self {
            sqlite_writer: sqlite.as_ref().map(|_| Default::default()),
            sqlite_checkpoint: sqlite
                .as_ref()
                .map(|_| maintenance::checkpoint::Checkpoint::open(url))
                .transpose()?,
            backend,
            repository,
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

fn is_unique_violation(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<sqlx::Error>()
        .and_then(sqlx::Error::as_database_error)
        .is_some_and(|error| error.is_unique_violation())
}

pub(crate) const VERIFY_SQLITE_SESSION: &str =
    "SELECT CAST(b.timeout=5000 AND f.foreign_keys=1 AND s.synchronous=2 AS BIGINT)
     FROM pragma_busy_timeout() b,pragma_foreign_keys() f,pragma_synchronous() s";

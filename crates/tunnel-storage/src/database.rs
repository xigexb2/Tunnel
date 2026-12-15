//! 数据库入口在业务连接池开放前检查或初始化当前格式。

mod backup_snapshot;
mod catalog;
pub(crate) mod connection;
mod definition;
pub(crate) mod fence;
mod format;
pub(crate) mod gateway_owner;
mod indexes;
pub mod maintenance;
pub(crate) mod managed_bootstrap;
mod runtime_state;
mod schema;
mod upgrade;
pub use upgrade::enable_gateway_upgrade;

use crate::{Backend, Database};
use anyhow::{Context, Result, ensure};
use connection::{MaintenanceConnection, configure_maintenance};
use gateway_owner::GatewayOwner;
use std::path::Path;

impl Database {
    /// 打开 SQLite，管理命令可与同版本服务共享数据卷。
    pub async fn open_sqlite(url: &str, dir: &Path) -> Result<Self> {
        Self::open_versioned(url, Backend::Sqlite, Some(dir), None).await
    }

    /// 打开 PostgreSQL 或 MySQL，外部会话各自持有运行期数据库锁。
    pub async fn open_external(url: &str, backend: Backend) -> Result<Self> {
        ensure!(
            !matches!(backend, Backend::Sqlite),
            "必须提供 SQLite 数据目录"
        );
        Self::open_versioned(url, backend, None, None).await
    }

    /// 校验或创建数据库结构，并按调用方身份配置业务连接池。
    async fn open_versioned(
        url: &str,
        backend: Backend,
        dir: Option<&Path>,
        owner: Option<GatewayOwner>,
    ) -> Result<Self> {
        let sqlite = match dir {
            Some(dir) => Some(fence::SqliteLocks::open(dir).await?),
            None => None,
        };
        let mut connection = MaintenanceConnection::connect(url, backend).await?;
        fence::lock_startup(&mut connection, backend).await?;
        if let Some(owner) = &owner {
            owner.verify(&mut connection, backend).await?;
        }
        let state = format::startup(&mut connection, backend).await?;
        let initialize = matches!(state, format::State::Empty | format::State::Initializing);
        let upgrade = matches!(state, format::State::Upgrade);
        if !initialize {
            maintenance::recovery::ensure_inactive(&mut connection).await?;
        }
        let restore_wal = sqlite.is_some() && connection.sqlite_journal_mode(false).await? != "wal";
        let maintenance = initialize || upgrade || restore_wal;
        let sqlite_exclusive = sqlite.is_some() && maintenance;
        if maintenance {
            configure_maintenance(&mut connection, backend).await?;
            fence::lock_exclusive(&mut connection, backend, sqlite.as_ref()).await?;
        }
        if upgrade {
            if let Some(owner) = &owner {
                owner.verify(&mut connection, backend).await?;
            }
            upgrade::run(&mut connection, backend).await?;
        }
        if restore_wal {
            ensure!(
                connection.sqlite_journal_mode(true).await? == "wal",
                "SQLite 未能启用 WAL"
            );
        }
        if initialize {
            format::initialize(&mut connection, backend).await?;
        }
        maintenance::recovery::ensure_inactive(&mut connection).await?;
        if let Some(sqlite) = &sqlite {
            sqlite.enter_runtime(sqlite_exclusive)?;
        }
        // 关闭启动会话即释放外部数据库的会话锁，业务会话检查当前格式。
        connection.close().await.context("关闭数据库启动会话失败")?;
        let repository = crate::repository::Repository::open(url, backend, owner)?;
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
            match database.ensure_port_policy().await {
                Ok(()) => break,
                Err(error) if attempt < 2 && is_unique_violation(&error) => {
                    // 并发启动时另一实例可能已创建策略行，重读后确认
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

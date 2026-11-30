//! 迁移期间关闭新会话准入，只有排空已获准的写连接才能修改数据库结构。

use super::ledger;
use anyhow::{Context, Result, ensure};
use sqlx::AnyConnection;
use std::{
    fs::{File, OpenOptions, TryLockError},
    path::Path,
    time::Duration,
};

use crate::Backend;

const MYSQL_SLOTS: i64 = 32;

pub(super) struct SqliteLocks {
    _gate: File,
    runtime: File,
}

impl SqliteLocks {
    pub(super) async fn open(dir: &Path) -> Result<Self> {
        let gate = dir.join("state.db.upgrade.lock");
        let runtime = dir.join("state.db.runtime.lock");
        let locks = tokio::task::spawn_blocking(move || -> Result<Self> {
            Ok(Self {
                _gate: lock_file(&gate)?,
                runtime: lock_file(&runtime)?,
            })
        })
        .await??;
        let mut attempts = 0;
        loop {
            match locks._gate.try_lock() {
                Ok(()) => return Ok(locks),
                Err(TryLockError::WouldBlock) if attempts < 49 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => {
                    return Err(lock_error(error)).context("获取 SQLite 数据库启动检查锁失败");
                }
            }
        }
    }

    pub(super) fn enter_runtime(&self, exclusive: bool) -> Result<()> {
        if exclusive {
            self.runtime.unlock().context("释放 SQLite 迁移锁失败")?;
        }
        self.runtime
            .try_lock_shared()
            .map_err(lock_error)
            .context("获取 SQLite 运行锁失败")
    }

    pub(super) fn into_runtime(self) -> File {
        self.runtime
    }
}

fn lock_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .context("打开 SQLite 数据卷锁文件失败")
}

fn lock_error(error: TryLockError) -> std::io::Error {
    error.into()
}

const POSTGRES_GATE: &str =
    "SELECT CASE WHEN pg_try_advisory_lock(1414876750,1) THEN 1::bigint ELSE 0::bigint END";
const POSTGRES_UPGRADE: &str =
    "SELECT CASE WHEN pg_try_advisory_lock(1414876750,2) THEN 1::bigint ELSE 0::bigint END";
const POSTGRES_RUNTIME: &str =
    "SELECT CASE WHEN pg_try_advisory_lock_shared(1414876750,2) THEN 1::bigint ELSE 0::bigint END";
const MYSQL_GATE: &str =
    "SELECT CAST(GET_LOCK(CONCAT('xigexb-tunnel:g:',MD5(DATABASE())),5) AS SIGNED)";
const MYSQL_RELEASE_GATE: &str =
    "SELECT CAST(RELEASE_LOCK(CONCAT('xigexb-tunnel:g:',MD5(DATABASE()))) AS SIGNED)";

pub(super) async fn lock_migration_gate(
    connection: &mut AnyConnection,
    backend: Backend,
) -> Result<()> {
    let statement = match backend {
        Backend::Sqlite => return Ok(()),
        Backend::Postgres => POSTGRES_GATE,
        Backend::Mysql => MYSQL_GATE,
    };
    let mut attempts = 0;
    loop {
        if flag(connection, statement).await? {
            return Ok(());
        }
        attempts += 1;
        ensure!(
            matches!(backend, Backend::Postgres) && attempts < 50,
            "数据库正在进行启动检查，请稍后重试"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub(super) async fn lock_schema(
    connection: &mut AnyConnection,
    backend: Backend,
    sqlite: Option<&SqliteLocks>,
) -> Result<()> {
    let available = match backend {
        Backend::Sqlite => {
            sqlite
                .context("缺少 SQLite 数据卷锁")?
                .runtime
                .try_lock()
                .map_err(lock_error)
                .context("SQLite 仍有存活的运行实例，请先停止并排空该数据库的服务")?;
            true
        }
        Backend::Postgres => flag(connection, POSTGRES_UPGRADE).await?,
        Backend::Mysql => {
            // 入口锁已持有，现有会话只能释放槽位，此时不会有新会话占用已检查的槽位。
            for slot in 0..MYSQL_SLOTS {
                let free: Option<i64> = sqlx::query_scalar(
                    "SELECT CAST(IS_FREE_LOCK(CONCAT('xigexb-tunnel:r:',MD5(DATABASE()),':',?)) AS SIGNED)",
                )
                .bind(slot)
                .fetch_one(&mut *connection)
                .await?;
                ensure!(
                    free == Some(1),
                    "MySQL 仍有存活的运行实例，请先停止并排空该数据库的服务"
                );
            }
            true
        }
    };
    ensure!(
        available,
        "PostgreSQL 仍有存活的运行实例，请先停止并排空该数据库的服务"
    );
    Ok(())
}

pub(super) async fn enter_runtime(connection: &mut AnyConnection, backend: Backend) -> Result<()> {
    configure_external_runtime(connection, backend).await?;
    match backend {
        Backend::Sqlite => return Ok(()),
        Backend::Postgres => ensure!(
            flag(connection, POSTGRES_RUNTIME).await?,
            "PostgreSQL 正在升级"
        ),
        Backend::Mysql => {
            // 先限制空闲会话寿命，暂停的进程不会无限期持有准入锁。
            sqlx::query("SET SESSION wait_timeout=12")
                .execute(&mut *connection)
                .await?;
            lock_migration_gate(connection, backend).await?;
        }
    }
    ledger::require_current(connection).await?;
    if matches!(backend, Backend::Mysql) {
        // 槽锁与实际执行业务 SQL 的会话同寿命，连接中断时由数据库释放。
        let mut available = false;
        for slot in 0..MYSQL_SLOTS {
            let taken: Option<i64> = sqlx::query_scalar(
                "SELECT CAST(GET_LOCK(CONCAT('xigexb-tunnel:r:',MD5(DATABASE()),':',?),0) AS SIGNED)",
            )
            .bind(slot)
            .fetch_one(&mut *connection)
            .await?;
            if taken == Some(1) {
                available = true;
                break;
            }
        }
        ensure!(available, "MySQL 运行连接锁槽已满");
        ensure!(
            flag(connection, MYSQL_RELEASE_GATE).await?,
            "释放 MySQL 会话准入锁失败"
        );
    }
    Ok(())
}

async fn configure_external_runtime(
    connection: &mut AnyConnection,
    backend: Backend,
) -> Result<()> {
    let statements: &[&str] = match backend {
        Backend::Sqlite => &[],
        Backend::Postgres => &["SET lock_timeout='5s'"],
        Backend::Mysql => &[
            "SET SESSION lock_wait_timeout=5",
            "SET SESSION innodb_lock_wait_timeout=8",
            "SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ",
        ],
    };
    for statement in statements {
        sqlx::query(statement)
            .execute(&mut *connection)
            .await
            .context("配置数据库业务会话锁等待失败")?;
    }
    Ok(())
}

async fn flag(connection: &mut AnyConnection, query: &str) -> Result<bool> {
    Ok(sqlx::query_scalar::<_, Option<i64>>(query)
        .fetch_one(connection)
        .await?
        == Some(1))
}

//! 数据库维护锁阻止新会话，并校验现有业务连接已退出。

use super::{connection::RuntimeConnection, format};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{File, OpenOptions, TryLockError},
    path::Path,
    time::Duration,
};

use crate::Backend;

const MYSQL_SLOTS: i64 = 32;

/// 持有本地数据卷的启动检查锁与运行锁句柄
pub(super) struct SqliteLocks {
    _gate: File,
    runtime: File,
}

impl SqliteLocks {
    /// 打开数据卷锁文件并等待启动检查锁，超过等待上限时返回错误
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

    /// 按启动检查结果将本地运行锁转换为共享持有
    pub(super) fn enter_runtime(&self, exclusive: bool) -> Result<()> {
        if exclusive {
            self.runtime.unlock().context("释放 SQLite 维护锁失败")?;
        }
        self.runtime
            .try_lock_shared()
            .map_err(lock_error)
            .context("获取 SQLite 运行锁失败")
    }

    /// 转移运行锁句柄，释放已完成检查的启动锁
    pub(super) fn into_runtime(self) -> File {
        self.runtime
    }

    pub(super) fn lock_runtime_exclusive(&self) -> Result<()> {
        self.runtime
            .try_lock()
            .map_err(lock_error)
            .context("SQLite 仍有存活的运行实例，请先停止并排空该数据库的服务")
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
const POSTGRES_EXCLUSIVE: &str =
    "SELECT CASE WHEN pg_try_advisory_lock(1414876750,2) THEN 1::bigint ELSE 0::bigint END";
const POSTGRES_RUNTIME: &str =
    "SELECT CASE WHEN pg_try_advisory_lock_shared(1414876750,2) THEN 1::bigint ELSE 0::bigint END";
const MYSQL_GATE: &str =
    "SELECT CAST(GET_LOCK(CONCAT('xigexb-tunnel:g:',MD5(DATABASE())),5) AS SIGNED)";
const MYSQL_RELEASE_GATE: &str =
    "SELECT CAST(RELEASE_LOCK(CONCAT('xigexb-tunnel:g:',MD5(DATABASE()))) AS SIGNED)";

/// 检查原生导入锁，前一次导入未结束时拒绝继续恢复
pub(super) async fn wait_for_backup_import(
    connection: &mut impl RuntimeConnection,
    backend: Backend,
) -> Result<()> {
    let (lock, unlock) = match backend {
        Backend::Postgres => (
            "SELECT CASE WHEN pg_try_advisory_lock(1414876750,4) THEN 1::bigint ELSE 0::bigint END",
            "SELECT CASE WHEN pg_advisory_unlock(1414876750,4) THEN 1::bigint ELSE 0::bigint END",
        ),
        Backend::Mysql => (
            "SELECT CAST(GET_LOCK(CONCAT('xigexb-tunnel:b:',MD5(DATABASE())),5) AS SIGNED)",
            "SELECT CAST(RELEASE_LOCK(CONCAT('xigexb-tunnel:b:',MD5(DATABASE()))) AS SIGNED)",
        ),
        Backend::Sqlite => return Ok(()),
    };
    for attempt in 0..50 {
        if connection.flag(lock, None).await? {
            ensure!(connection.flag(unlock, None).await?, "释放备份导入锁失败");
            return Ok(());
        }
        if !matches!(backend, Backend::Postgres) || attempt == 49 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("前一次数据库导入仍在执行")
}

/// 取得外部数据库中串行化启动检查的会话锁
pub(super) async fn lock_startup(
    connection: &mut impl RuntimeConnection,
    backend: Backend,
) -> Result<()> {
    let statement = match backend {
        Backend::Sqlite => return Ok(()),
        Backend::Postgres => POSTGRES_GATE,
        Backend::Mysql => MYSQL_GATE,
    };
    let mut attempts = 0;
    loop {
        if connection.flag(statement, None).await? {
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

/// 确认数据库无运行会话，并取得驱动支持的维护期排他锁
pub(super) async fn lock_exclusive(
    connection: &mut impl RuntimeConnection,
    backend: Backend,
    sqlite: Option<&SqliteLocks>,
) -> Result<()> {
    let available = match backend {
        Backend::Sqlite => {
            sqlite
                .context("缺少 SQLite 数据卷锁")?
                .lock_runtime_exclusive()?;
            true
        }
        Backend::Postgres => connection.flag(POSTGRES_EXCLUSIVE, None).await?,
        Backend::Mysql => {
            // 入口锁已持有，现有会话只能释放槽位，此时不会有新会话占用已检查的槽位。
            for slot in 0..MYSQL_SLOTS {
                let free = connection.flag(
                    "SELECT CAST(IS_FREE_LOCK(CONCAT('xigexb-tunnel:r:',MD5(DATABASE()),':',?)) AS SIGNED)",
                    Some(slot),
                )
                .await?;
                ensure!(
                    free,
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

/// 配置外部业务会话超时并校验当前格式，随后登记运行期锁
pub(crate) async fn enter_runtime(
    connection: &mut impl RuntimeConnection,
    backend: Backend,
) -> Result<()> {
    configure_external_runtime(connection, backend).await?;
    match backend {
        Backend::Sqlite => return Ok(()),
        Backend::Postgres => ensure!(
            connection.flag(POSTGRES_RUNTIME, None).await?,
            "PostgreSQL 正在执行数据库维护"
        ),
        Backend::Mysql => {
            // 先限制空闲会话寿命，暂停的进程不会无限期持有准入锁。
            connection.statement("SET SESSION wait_timeout=12").await?;
            lock_startup(connection, backend).await?;
        }
    }
    format::require_current(connection).await?;
    if matches!(backend, Backend::Mysql) {
        // 槽锁与实际执行业务 SQL 的会话同寿命，连接中断时由数据库释放。
        let mut available = false;
        for slot in 0..MYSQL_SLOTS {
            let statement = "SELECT CAST(GET_LOCK(CONCAT('xigexb-tunnel:r:',MD5(DATABASE()),':',?),0) AS SIGNED)";
            if connection.flag(statement, Some(slot)).await? {
                available = true;
                break;
            }
        }
        ensure!(available, "MySQL 运行连接锁槽已满");
        ensure!(
            connection.flag(MYSQL_RELEASE_GATE, None).await?,
            "释放 MySQL 会话准入锁失败"
        );
    }
    Ok(())
}

async fn configure_external_runtime(
    connection: &mut impl RuntimeConnection,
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
        connection
            .statement(statement)
            .await
            .context("配置数据库业务会话锁等待失败")?;
    }
    Ok(())
}

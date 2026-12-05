//! 数据库结构预检、SQLite 停机快照与后台 WAL 维护。

mod backup_catalog;
pub(crate) mod checkpoint;
mod cold_restore;
pub mod recovery;
pub use checkpoint::CheckpointSnapshot;
pub use cold_restore::cold_restore_signature;

use super::{
    connection::{MaintenanceConnection, RuntimeConnection},
    fence, format,
};
use crate::Backend;
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sqlx::Connection;
use std::{fs, path::Path};
use uuid::Uuid;

/// 数据库预检结果，未登记结构时 `schema_ready` 为空，日志模式仅适用于 SQLite
#[derive(Serialize)]
pub struct Inspection {
    backend: &'static str,
    engine_version: String,
    schema_ready: Option<bool>,
    journal_mode: Option<String>,
    secure_recovery: Option<recovery::RecoveryState>,
}

/// 维护命令使用的借用连接参数，SQLite 必须提供数据目录，外部数据库仅使用连接串
pub struct Endpoint<'a> {
    pub url: &'a str,
    pub backend: Backend,
    pub sqlite_dir: Option<&'a Path>,
}

/// 在整个备份或恢复任务中阻止 Tunnel 打开同一数据库。
pub struct MaintenanceGuard {
    connection: Option<MaintenanceConnection>,
    _sqlite_locks: Option<fence::SqliteLocks>,
    sqlite_url: Option<String>,
}

/// 取得维护期准入锁，并确认同库无业务会话或未结束的导入
/// 调用方须在导出、恢复或回滚结束前持有返回的守卫
pub async fn exclusive(endpoint: Endpoint<'_>) -> Result<MaintenanceGuard> {
    let (connection, sqlite_locks) = match (endpoint.backend, endpoint.sqlite_dir) {
        (Backend::Sqlite, Some(dir)) => {
            // SQLite 恢复会替换数据库文件，维护锁不能持有数据库本身的句柄。
            let locks = fence::SqliteLocks::open(dir).await?;
            locks.lock_runtime_exclusive()?;
            (None, Some(locks))
        }
        (backend @ (Backend::Postgres | Backend::Mysql), None) => {
            let mut connection = MaintenanceConnection::connect(endpoint.url, backend).await?;
            if matches!(backend, Backend::Mysql) {
                // 保持准入锁跨越原生导出、文件操作和回滚。
                connection
                    .session()
                    .statement("SET SESSION wait_timeout=14400")
                    .await?;
            }
            fence::lock_startup(&mut connection, backend).await?;
            fence::lock_exclusive(&mut connection, backend, None).await?;
            fence::wait_for_backup_import(&mut connection, backend).await?;
            (Some(connection), None)
        }
        _ => anyhow::bail!("数据库类型与本地数据目录不匹配"),
    };
    Ok(MaintenanceGuard {
        connection,
        _sqlite_locks: sqlite_locks,
        sqlite_url: endpoint.sqlite_dir.map(|_| endpoint.url.to_owned()),
    })
}

/// 持启动检查锁只读核对数据库结构。
pub async fn inspect(endpoint: Endpoint<'_>) -> Result<Inspection> {
    let (report, connection) = open(endpoint, false).await?;
    connection.connection.close().await?;
    Ok(report)
}

/// 持 SQLite 排他运行锁生成一致快照，验证后原子发布到尚不存在的路径。
pub async fn backup_sqlite(endpoint: Endpoint<'_>, destination: &Path) -> Result<Inspection> {
    ensure!(
        matches!(endpoint.backend, Backend::Sqlite),
        "SQLite 快照要求本地数据库"
    );
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = tokio::fs::canonicalize(parent)
        .await
        .context("打开快照输出目录失败")?;
    let name = destination.file_name().context("请指定快照文件名")?;
    let destination = parent.join(name);
    match tokio::fs::symlink_metadata(&destination).await {
        Ok(_) => anyhow::bail!("快照目标已存在"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("检查快照目标失败"),
    }

    let (mut report, mut source) = open(endpoint, true).await?;
    ensure!(
        report.schema_ready == Some(true),
        "SQLite 快照要求已初始化的当前格式"
    );
    recovery::ensure_inactive(&mut source.connection).await?;
    // 临时文件与正式目标位于同一目录，创建时采用仓库的私有文件权限。
    let temporary = parent.join(format!(".sqlite-snapshot-{}.tmp", Uuid::new_v4()));
    tunnel_pki::write_new(&temporary, &[]).context("创建快照临时文件失败")?;
    let temporary = TemporarySnapshot(temporary);
    let name = temporary.0.to_str().context("快照路径必须使用 UTF-8")?;
    let sqlite_name = name.strip_prefix(r"\\?\").unwrap_or(name);
    source
        .connection
        .session()
        .execute("VACUUM INTO ?", &[sqlite_name.into()])
        .await
        .context("写入 SQLite 一致快照失败")?;
    report.secure_recovery = Some(seal_snapshot(&temporary.0).await?);

    fs::OpenOptions::new()
        .write(true)
        .open(&temporary.0)?
        .sync_all()?;
    fs::hard_link(&temporary.0, &destination).context("原子发布 SQLite 快照失败")?;
    #[cfg(unix)]
    fs::File::open(&parent)?.sync_all()?;
    Ok(report)
}

struct LockedConnection {
    connection: MaintenanceConnection,
    _sqlite_locks: Option<fence::SqliteLocks>,
}

async fn open(endpoint: Endpoint<'_>, exclusive: bool) -> Result<(Inspection, LockedConnection)> {
    let backend = endpoint.backend;
    let sqlite = match (backend, endpoint.sqlite_dir) {
        (Backend::Sqlite, Some(dir)) => Some(fence::SqliteLocks::open(dir).await?),
        (Backend::Postgres | Backend::Mysql, None) => None,
        _ => anyhow::bail!("数据库类型与本地数据目录不匹配"),
    };
    let mut connection = MaintenanceConnection::connect(endpoint.url, backend).await?;
    fence::lock_startup(&mut connection, backend).await?;
    if exclusive {
        fence::lock_exclusive(&mut connection, backend, sqlite.as_ref()).await?;
    }
    let (engine, engine_query) = match backend {
        Backend::Sqlite => ("sqlite", "SELECT sqlite_version() AS version"),
        Backend::Postgres => (
            "postgres",
            "SELECT current_setting('server_version') AS version",
        ),
        Backend::Mysql => ("mysql", "SELECT VERSION() AS version"),
    };
    let engine_version = connection
        .session()
        .fetch_one(engine_query, &[])
        .await?
        .required_text(0)?;
    let schema_ready = format::inspect(&mut connection, backend).await?;
    let secure_recovery = if schema_ready == Some(true) {
        recovery::read_state(&mut connection).await?
    } else {
        None
    };
    let journal_mode = if matches!(backend, Backend::Sqlite) {
        sqlite_quick_check(&mut connection).await?;
        Some(connection.sqlite_journal_mode(false).await?)
    } else {
        None
    };
    Ok((
        Inspection {
            backend: engine,
            engine_version,
            schema_ready,
            journal_mode,
            secure_recovery,
        },
        LockedConnection {
            connection,
            _sqlite_locks: sqlite,
        },
    ))
}

const QUICK_CHECK: &str = "PRAGMA quick_check(1)";

async fn seal_snapshot(path: &Path) -> Result<recovery::RecoveryState> {
    use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};

    let options = SqliteConnectOptions::new().filename(path);
    let mut connection = SqliteConnection::connect_with(&options)
        .await
        .context("打开 SQLite 快照失败")?;
    let state = recovery::seal_snapshot(&mut connection).await?;
    let result: String = sqlx::query_scalar(QUICK_CHECK)
        .fetch_one(&mut connection)
        .await
        .context("读取 SQLite 快照检查结果失败")?;
    connection.close().await?;
    ensure!(result == "ok", "SQLite 快照完整性检查失败");
    Ok(state)
}

async fn sqlite_quick_check(connection: &mut MaintenanceConnection) -> Result<()> {
    let result = connection
        .session()
        .fetch_one(QUICK_CHECK, &[])
        .await
        .context("读取 SQLite 完整性检查结果失败")?
        .required_text(0)?;
    ensure!(result == "ok", "SQLite 完整性检查失败");
    Ok(())
}

struct TemporarySnapshot(std::path::PathBuf);

impl Drop for TemporarySnapshot {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

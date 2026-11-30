//! 数据库结构预检、SQLite 停机快照与后台 WAL 维护。

pub mod recovery;

use super::{CONNECTION_TIMEOUT, configure_session, fence, ledger, sqlite_journal_mode, transfer};
use crate::{Backend, Database, transfer::Endpoint};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sqlx::{AnyConnection, Connection, Row, any::AnyConnectOptions};
use std::{fs, future, path::Path, time::Duration};
use uuid::Uuid;

const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(60);
const CHECKPOINT_BACKLOG_PAGES: i64 = 4096;

#[derive(Serialize)]
pub struct Inspection {
    backend: &'static str,
    engine_version: String,
    applied_schema: usize,
    pending_schema: Option<usize>,
    target_schema: usize,
    unversioned: bool,
    journal_mode: Option<String>,
    secure_recovery: Option<recovery::RecoveryState>,
}

/// 持启动检查锁核对现有结构，不执行迁移或补写业务记录。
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
        report.target_schema == report.applied_schema && report.pending_schema.is_none(),
        "请先完成 SQLite 升级再生成受控恢复快照"
    );
    recovery::ensure_inactive(&mut source.connection).await?;
    // 临时文件与正式目标位于同一目录，创建时采用仓库的私有文件权限。
    let temporary = parent.join(format!(".sqlite-snapshot-{}.tmp", Uuid::new_v4()));
    tunnel_pki::write_new(&temporary, &[]).context("创建快照临时文件失败")?;
    let temporary = TemporarySnapshot(temporary);
    let name = temporary.0.to_str().context("快照路径必须使用 UTF-8")?;
    let sqlite_name = name.strip_prefix(r"\\?\").unwrap_or(name);
    sqlx::query("VACUUM INTO ?")
        .bind(sqlite_name)
        .execute(&mut source.connection)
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
    connection: AnyConnection,
    _sqlite_locks: Option<fence::SqliteLocks>,
}

async fn open(endpoint: Endpoint<'_>, exclusive: bool) -> Result<(Inspection, LockedConnection)> {
    let backend = endpoint.backend;
    let sqlite = match (backend, endpoint.sqlite_dir) {
        (Backend::Sqlite, Some(dir)) => Some(fence::SqliteLocks::open(dir).await?),
        (Backend::Postgres | Backend::Mysql, None) => None,
        _ => anyhow::bail!("数据库类型与本地数据目录不匹配"),
    };
    sqlx::any::install_default_drivers();
    let mut connection = connect(endpoint.url).await?;
    configure_session(&mut connection, backend).await?;
    fence::lock_migration_gate(&mut connection, backend).await?;
    if exclusive {
        fence::lock_schema(&mut connection, backend, sqlite.as_ref()).await?;
    }
    let (engine, engine_query) = match backend {
        Backend::Sqlite => ("sqlite", "SELECT sqlite_version() AS version"),
        Backend::Postgres => (
            "postgres",
            "SELECT current_setting('server_version') AS version",
        ),
        Backend::Mysql => ("mysql", "SELECT VERSION() AS version"),
    };
    let row = sqlx::query(engine_query).fetch_one(&mut connection).await?;
    let engine_version = crate::row::utf8(&row, "version")?;
    let version = ledger::inspect(&mut connection, backend).await?;
    if version.complete() {
        transfer::ensure_startable(&mut connection).await?;
    }
    let secure_recovery = if version.has_recovery_fence {
        recovery::read_state(&mut connection).await?
    } else {
        None
    };
    let journal_mode = if matches!(backend, Backend::Sqlite) {
        sqlite_quick_check(&mut connection).await?;
        Some(sqlite_journal_mode(&mut connection, false).await?)
    } else {
        None
    };
    let (applied_schema, pending_schema, target_schema, unversioned) = version.describe();
    Ok((
        Inspection {
            backend: engine,
            engine_version,
            applied_schema,
            pending_schema,
            target_schema,
            unversioned,
            journal_mode,
            secure_recovery,
        },
        LockedConnection {
            connection,
            _sqlite_locks: sqlite,
        },
    ))
}

async fn connect(url: &str) -> Result<AnyConnection> {
    let options: AnyConnectOptions = url.parse().context("数据库连接参数无效")?;
    tokio::time::timeout(CONNECTION_TIMEOUT, AnyConnection::connect_with(&options))
        .await
        .context("连接数据库超时")?
        .context("连接数据库失败")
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

async fn sqlite_quick_check(connection: &mut AnyConnection) -> Result<()> {
    let result: String = sqlx::query_scalar(QUICK_CHECK)
        .fetch_one(connection)
        .await
        .context("读取 SQLite 完整性检查结果失败")?;
    ensure!(result == "ok", "SQLite 完整性检查失败");
    Ok(())
}

struct TemporarySnapshot(std::path::PathBuf);

impl Drop for TemporarySnapshot {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl Database {
    /// 仅在 SQLite 连接空闲时执行 PASSIVE checkpoint，忙时交给下一次周期。
    pub async fn run_sqlite_checkpoint(&self) {
        let Some(writer) = &self.sqlite_writer else {
            return future::pending().await;
        };
        let first = tokio::time::Instant::now() + CHECKPOINT_INTERVAL;
        let mut ticker = tokio::time::interval_at(first, CHECKPOINT_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let Some(_permit) = writer.try_idle() else {
                continue;
            };
            let Some(mut connection) = self.pool.try_acquire() else {
                continue;
            };
            match checkpoint(&mut connection).await {
                Ok((total, done)) if total.saturating_sub(done) >= CHECKPOINT_BACKLOG_PAGES => {
                    tracing::warn!(
                        wal_pages = total,
                        checkpoint_pages = done,
                        "SQLite WAL 积压"
                    );
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, "SQLite 后台 checkpoint 失败"),
            }
        }
    }
}

async fn checkpoint(connection: &mut AnyConnection) -> Result<(i64, i64)> {
    let result = sqlx::query("PRAGMA wal_checkpoint(PASSIVE)")
        .fetch_one(connection)
        .await?;
    Ok((result.try_get("log")?, result.try_get("checkpointed")?))
}

//! 定期执行 SQLite 被动检查点，并在写入路径之外报告 WAL 积压。

use crate::{Database, repository::NativePool};
use anyhow::{Context, Result, ensure};
use sqlx::{Row, SqliteConnection, sqlite::SqliteConnectOptions};
use std::{
    future,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

const INTERVAL: Duration = Duration::from_secs(60);
const WARN_BACKLOG_PAGES: u64 = 4096;
const WARN_BACKLOG_AGE: Duration = Duration::from_secs(180);

/// SQLite 后台 WAL 检查点连接及采样状态
pub(crate) struct Checkpoint {
    wal: PathBuf,
    observation: Mutex<Observation>,
}

#[derive(Default)]
struct Observation {
    sample: Option<(Instant, CheckpointSample)>,
    backlog_since: Option<Instant>,
    reported: bool,
    skipped: u64,
    busy: u64,
    failed: u64,
}

/// SQLite 检查点指标只读取后台任务的样本，避免指标抓取压占数据库连接。
pub struct CheckpointSnapshot {
    pub sample: Option<CheckpointSample>,
    pub sample_age_seconds: Option<u64>,
    pub observed_backlog_seconds: u64,
    pub skipped: u64,
    pub busy: u64,
    pub failed: u64,
}

/// 一次 WAL 检查点返回的忙状态和页数
#[derive(Clone, Copy)]
pub struct CheckpointSample {
    pub log_pages: u64,
    pub checkpointed_pages: u64,
    pub wal_bytes: Option<u64>,
}

impl CheckpointSample {
    /// 按采样页数计算尚未完成检查点的页数
    pub fn pending_pages(self) -> u64 {
        self.log_pages.saturating_sub(self.checkpointed_pages)
    }
}

impl Checkpoint {
    pub(crate) fn open(url: &str) -> Result<Self> {
        let options: SqliteConnectOptions = url.parse().context("SQLite WAL 观测路径无效")?;
        let mut wal = options.get_filename().as_os_str().to_owned();
        wal.push("-wal");
        Ok(Self {
            wal: wal.into(),
            observation: Mutex::default(),
        })
    }

    fn snapshot(&self) -> CheckpointSnapshot {
        let observed = self
            .observation
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        CheckpointSnapshot {
            sample: observed.sample.map(|(_, sample)| sample),
            sample_age_seconds: observed.sample.map(|(at, _)| at.elapsed().as_secs()),
            observed_backlog_seconds: observed
                .backlog_since
                .map_or(0, |at| at.elapsed().as_secs()),
            skipped: observed.skipped,
            busy: observed.busy,
            failed: observed.failed,
        }
    }

    fn observe(&self, result: Sweep) {
        let mut observed = self
            .observation
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match result {
            Sweep::Skipped => observed.skipped += 1,
            Sweep::Busy => observed.busy += 1,
            Sweep::Sample(sample) => observed.record_sample(sample),
            Sweep::Failed(error) => {
                observed.failed += 1;
                tracing::warn!(%error, "SQLite 后台 checkpoint 失败");
            }
        }
    }
}

impl Observation {
    fn record_sample(&mut self, sample: CheckpointSample) {
        let now = Instant::now();
        self.sample = Some((now, sample));
        let pending = sample.pending_pages();
        if pending == 0 {
            if self.reported {
                tracing::info!(log_pages = sample.log_pages, "SQLite WAL 积压已清除");
            }
            self.backlog_since = None;
            self.reported = false;
            return;
        }
        let age = now.duration_since(*self.backlog_since.get_or_insert(now));
        if !self.reported && (pending >= WARN_BACKLOG_PAGES || age >= WARN_BACKLOG_AGE) {
            tracing::warn!(
                wal_pages = sample.log_pages,
                checkpoint_pages = sample.checkpointed_pages,
                pending_pages = pending,
                observed_backlog_seconds = age.as_secs(),
                "SQLite WAL 积压"
            );
            self.reported = true;
        }
    }
}

enum Sweep {
    Skipped,
    Busy,
    Sample(CheckpointSample),
    Failed(anyhow::Error),
}

impl Database {
    /// 返回本地 SQLite 最近的 WAL 检查点采样，外部库无此数据
    pub fn sqlite_checkpoint_snapshot(&self) -> Option<CheckpointSnapshot> {
        self.sqlite_checkpoint.as_ref().map(Checkpoint::snapshot)
    }

    /// 被动检查点只在写入空闲时执行，长读者持有快照时留下后续周期重试。
    pub async fn run_sqlite_checkpoint(&self) {
        let Some(checkpoint) = &self.sqlite_checkpoint else {
            return future::pending().await;
        };
        let first = tokio::time::Instant::now() + INTERVAL;
        let mut ticker = tokio::time::interval_at(first, INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            checkpoint.observe(self.sweep_checkpoint(&checkpoint.wal).await);
        }
    }

    async fn sweep_checkpoint(&self, wal: &Path) -> Sweep {
        let result = {
            let Some(_permit) = self
                .sqlite_writer
                .as_ref()
                .and_then(|writer| writer.try_idle())
            else {
                return Sweep::Skipped;
            };
            let NativePool::Sqlite(pool) = self.repository.write() else {
                return Sweep::Skipped;
            };
            let Some(mut connection) = pool.try_acquire() else {
                return Sweep::Skipped;
            };
            checkpoint_pages(&mut connection).await
        };
        match result {
            Ok(Some((log_pages, checkpointed_pages))) => Sweep::Sample(CheckpointSample {
                log_pages,
                checkpointed_pages,
                wal_bytes: wal_bytes(wal).await,
            }),
            Ok(None) => Sweep::Busy,
            Err(error) => Sweep::Failed(error),
        }
    }
}

async fn checkpoint_pages(connection: &mut SqliteConnection) -> Result<Option<(u64, u64)>> {
    let result = sqlx::query("PRAGMA wal_checkpoint(PASSIVE)")
        .fetch_one(connection)
        .await?;
    let busy: i64 = result.try_get("busy")?;
    if busy != 0 {
        return Ok(None);
    }
    let log: i64 = result.try_get("log")?;
    let checkpointed: i64 = result.try_get("checkpointed")?;
    ensure!(
        log >= 0 && checkpointed >= 0 && checkpointed <= log,
        "SQLite 检查点页数无效"
    );
    Ok(Some((log as u64, checkpointed as u64)))
}

async fn wal_bytes(path: &Path) -> Option<u64> {
    match tokio::fs::metadata(path).await {
        Ok(metadata) => Some(metadata.len()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(0),
        Err(_) => None,
    }
}

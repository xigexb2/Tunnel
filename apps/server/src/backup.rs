//! 管理数据库备份的调度、外部归档目录和数据库内的任务索引。

mod archive;
mod catalog;
pub(crate) mod cold_restore;
mod create;
mod database;
mod job;
mod s3;
mod schedule;
mod service;
pub(crate) mod telemetry;

use crate::{DatabaseArgs, Driver, secret_storage};
use anyhow::{Context, Result, ensure};
use catalog::{Catalog, Record, Status, Trigger};
use chrono::{DateTime, NaiveDate, Utc};
use std::{
    fs::{self, File, OpenOptions},
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Notify;
use tunnel_storage::Database;
use uuid::Uuid;

const ARCHIVE_DIR_ENV: &str = "TUNNEL_BACKUP_DIR";
const JOURNAL: &str = "restore.json";

/// 外部归档锁由监督进程持有，业务数据库连接只属于当前运行代次。
pub(crate) struct Backup {
    pub(crate) telemetry: telemetry::Timing,
    started: DateTime<Utc>,
    changed: Notify,
    io: tokio::sync::Mutex<()>,
    args: DatabaseArgs,
    root: PathBuf,
    _lock: File,
}

enum Job {
    Create(Uuid),
    Restore(Uuid),
}

impl Backup {
    /// 打开独立的归档空间并取得进程锁。恢复期间不需要保留运行连接。
    pub(crate) fn open(args: DatabaseArgs) -> Result<Arc<Self>> {
        let requested = archive_path(&args)?;
        if let Driver::Sqlite = args.database {
            let data = normalize_path(&args.data.resolve()?)?;
            let root = normalize_path(&requested)?;
            ensure!(
                !root.starts_with(&data) && !data.starts_with(&root),
                "备份归档目录与 SQLite 数据目录须彼此独立"
            );
        }
        if !secret_storage::exists(&requested)? {
            let parent = requested
                .parent()
                .filter(|path| !path.as_os_str().is_empty());
            if let Some(parent) = parent {
                fs::create_dir_all(parent).context("创建备份归档父目录")?;
            }
            match secret_storage::create_private_directory(&requested) {
                Ok(()) => {
                    if let Some(parent) = parent {
                        secret_storage::sync_directory(parent)?;
                    }
                }
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error).context("创建备份归档目录"),
            }
        }
        secret_storage::ensure_private_directory(&requested)?;
        let root = requested.canonicalize()?;
        let lock_path = root.join("catalog.lock");
        if secret_storage::exists(&lock_path)? {
            ensure!(
                fs::symlink_metadata(&lock_path)?.is_file(),
                "备份归档锁必须为普通文件"
            );
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options.open(lock_path)?;
        lock.try_lock().context("备份归档目录已有进程使用")?;
        Ok(Arc::new(Self {
            telemetry: telemetry::Timing::default(),
            started: Utc::now(),
            changed: Notify::new(),
            io: tokio::sync::Mutex::new(()),
            args,
            root,
            _lock: lock,
        }))
    }

    /// 启用管理入口前刷新数据库索引，并回收硬中断的导出临时文件。
    pub(crate) async fn load(&self, database: &Database) -> Result<()> {
        let _guard = self.io.lock().await;
        let mut next = Catalog::load(database).await?;
        let mut changed = false;
        for record in &mut next.records {
            self.clear_capture(record.id)?;
            if record.status != Status::Running {
                continue;
            }
            record.fail("备份任务在服务退出时中断");
            changed = true;
        }
        if changed {
            next.save(database).await?;
        }
        Ok(())
    }

    // 调用端持有 io 锁，并以数据库比较更新拒绝在已取消请求之后覆盖较新的数据。
    async fn update<T>(
        &self,
        db: &Database,
        operation: impl FnOnce(&mut Catalog) -> Result<T>,
    ) -> Result<T> {
        let previous = db
            .runtime_value(catalog::NAMESPACE, catalog::KEY)
            .await?
            .map(zeroize::Zeroizing::new);
        let expected = previous.as_deref().map(Vec::as_slice);
        let mut next = Catalog::decode(expected)?;
        let result = operation(&mut next)?;
        ensure!(
            db.compare_runtime_value(
                catalog::NAMESPACE,
                catalog::KEY,
                expected,
                Some(&next.encode()?)
            )
            .await?,
            "备份索引已变化"
        );
        Ok(result)
    }

    fn engine(&self) -> &'static str {
        match self.args.database {
            Driver::Sqlite => "sqlite",
            Driver::Mysql => "mysql",
            Driver::Postgres => "postgres",
        }
    }

    async fn enqueue_create(&self, db: &Database, day: Option<NaiveDate>) -> Result<Uuid> {
        let id = self
            .update(db, |catalog| {
                ensure!(!catalog.busy(), "已有备份或恢复任务正在运行");
                ensure!(catalog.settings.can_archive(), "请先配置 S3 对象存储");
                let trigger = if day.is_some() {
                    Trigger::Scheduled
                } else {
                    Trigger::Manual
                };
                let record = Record::new(trigger, &catalog.settings);
                let id = record.id;
                catalog.records.push(record);
                if let Some(day) = day {
                    catalog.last_scheduled = Some(day);
                }
                Ok(id)
            })
            .await?;
        if day.is_some() {
            tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", backup = %id, stage = "scheduled", "定时备份已入队");
        } else {
            tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", backup = %id, stage = "manual", "手动备份已入队");
        }
        self.changed.notify_one();
        Ok(id)
    }

    /// 等待已登记的任务，或按当前生效时区登记每日备份。
    async fn wait(&self, db: &Database) -> Job {
        loop {
            let changed = self.changed.notified();
            match Self::pending(db).await {
                Ok(Some(job)) => {
                    // 给管理接口留出发送任务受理响应的时间。
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    return job;
                }
                Ok(None) => {}
                Err(error) => tracing::warn!(%error, "读取待处理备份任务失败"),
            }
            tokio::select! {
                _ = changed => {}
                _ = tokio::time::sleep(Duration::from_secs(15)) => self.schedule(db).await,
            }
        }
    }

    async fn pending(db: &Database) -> Result<Option<Job>> {
        let catalog = Catalog::load(db).await?;
        if let Some(restore) = &catalog.restore
            && restore.status == Status::Running
        {
            return Ok(Some(Job::Restore(restore.id)));
        }
        Ok(catalog
            .records
            .iter()
            .find(|item| item.status == Status::Running)
            .map(|item| Job::Create(item.id)))
    }

    async fn schedule(&self, db: &Database) {
        let _guard = self.io.lock().await;
        let result = async {
            let current = Catalog::load(db).await?;
            if current.settings.can_archive() && !current.busy() {
                let since = current
                    .schedule_changed_at
                    .map_or(self.started, |changed| changed.max(self.started));
                let due =
                    schedule::due_day(&current.settings, current.last_scheduled, since, Utc::now());
                if let Some(day) = due {
                    self.enqueue_create(db, Some(day)).await?;
                }
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(%error, "登记定时备份失败");
        }
    }
}

fn archive_path(args: &DatabaseArgs) -> Result<PathBuf> {
    if let Some(path) = std::env::var_os(ARCHIVE_DIR_ENV) {
        ensure!(!path.is_empty(), "备份归档目录不能为空");
        return Ok(PathBuf::from(path));
    }
    let sibling = match args.database {
        Driver::Sqlite => args.data.resolve()?,
        _ => tunnel_config::default_data_path()?,
    };
    let parent = sibling.parent().context("无法定位默认备份归档目录")?;
    Ok(parent.join("backups"))
}

// 父路径使用真实目录，目标尚不存在时仍能检查数据卷的包含关系。
fn normalize_path(path: &Path) -> Result<PathBuf> {
    if let Some(parent) = path.parent()
        && !secret_storage::exists(path)?
    {
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        return Ok(normalize_path(parent)?.join(path.file_name().context("目录缺少名称")?));
    }
    Ok(path.canonicalize()?)
}

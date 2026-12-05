//! 调度同版本备份与恢复，执行前由网关监督器回收业务运行代次。

mod archive;
mod catalog;
mod database;
mod job;
mod restore_files;
mod s3;
mod service;

use crate::{DatabaseArgs, Driver};
use anyhow::{Context, Result, ensure};
use catalog::{Catalog, Record, Status, Trigger};
use chrono::{Timelike, Utc};
use chrono_tz::Tz;
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::sync::Notify;
use uuid::Uuid;

pub(crate) struct Backup {
    catalog: Mutex<Catalog>,
    changed: Notify,
    io: tokio::sync::Mutex<()>,
    args: DatabaseArgs,
    data: PathBuf,
    logs: PathBuf,
    root: PathBuf,
    clustered: bool,
    _lock: File,
}

pub(crate) fn has_restore_stage(data: &Path) -> Result<bool> {
    crate::secret_storage::exists(&data.join(".tunnel-backups/restore"))
}

pub(crate) enum Job {
    Create(Uuid),
    Restore(Uuid),
}

impl Backup {
    pub(crate) fn open(args: DatabaseArgs, logs: &Path, clustered: bool) -> Result<Arc<Self>> {
        let data = args.data.resolve()?;
        fs::create_dir_all(&data)?;
        fs::create_dir_all(logs)?;
        let data = data.canonicalize()?;
        let logs = logs.canonicalize()?;
        let root = data.join(".tunnel-backups");
        if !crate::secret_storage::exists(&root)? {
            crate::secret_storage::create_private_directory(&root)?;
        }
        crate::secret_storage::ensure_private_directory(&root)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("catalog.lock"))?;
        lock.try_lock().context("备份目录已有进程使用")?;
        let mut catalog = Catalog::load(&root)?;
        for record in &mut catalog.records {
            if record.status == Status::Running {
                for name in [format!("{}.sql", record.id), record.object()] {
                    let interrupted = root.join(name);
                    if crate::secret_storage::exists(&interrupted)? {
                        fs::remove_file(interrupted)?;
                    }
                }
                record.fail("备份任务在服务退出时中断");
            }
        }
        ensure!(
            catalog.restore.is_some() || !has_restore_stage(&data)?,
            "发现未登记的恢复目录，请检查备份索引"
        );
        catalog.save(&root)?;
        Ok(Arc::new(Self {
            catalog: Mutex::new(catalog),
            changed: Notify::new(),
            io: tokio::sync::Mutex::new(()),
            args,
            data,
            logs,
            root,
            clustered,
            _lock: lock,
        }))
    }

    fn state(&self) -> MutexGuard<'_, Catalog> {
        self.catalog
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn update<T>(&self, operation: impl FnOnce(&mut Catalog) -> Result<T>) -> Result<T> {
        let mut current = self.state();
        let mut next = current.clone();
        let result = operation(&mut next)?;
        next.save(&self.root)?;
        *current = next;
        Ok(result)
    }

    fn ensure_available(&self) -> Result<()> {
        ensure!(!self.clustered, "完整备份与恢复需要独占网关和数据库");
        ensure!(
            !self.logs.starts_with(&self.data) && !self.data.starts_with(&self.logs),
            "数据与日志目录须彼此独立"
        );
        Ok(())
    }

    fn engine(&self) -> &'static str {
        match self.args.database {
            Driver::Sqlite => "sqlite",
            Driver::Mysql => "mysql",
            Driver::Postgres => "postgres",
        }
    }

    fn enqueue_create(&self, trigger: Trigger) -> Result<Uuid> {
        self.ensure_available()?;
        let id = self.update(|catalog| {
            ensure!(!catalog.busy(), "已有备份或恢复任务正在运行");
            let record = Record::new(trigger, &catalog.settings);
            let id = record.id;
            catalog.records.push(record);
            if trigger == Trigger::Scheduled {
                let timezone: Tz = catalog.settings.timezone.parse().context("时区无效")?;
                catalog.last_scheduled = Some(Utc::now().with_timezone(&timezone).date_naive());
            }
            Ok(id)
        })?;
        self.changed.notify_one();
        Ok(id)
    }

    pub(crate) async fn wait(&self) -> Job {
        loop {
            let changed = self.changed.notified();
            if let Some(job) = self.pending() {
                // 给管理接口留出发送任务受理响应的时间。
                tokio::time::sleep(Duration::from_secs(1)).await;
                return job;
            }
            tokio::select! {
                _ = changed => {}
                _ = tokio::time::sleep(Duration::from_secs(15)) => {
                    self.schedule();
                }
            }
        }
    }

    pub(crate) fn interrupted_restore(&self) -> Option<Job> {
        let catalog = self.state();
        catalog
            .restore
            .as_ref()
            .filter(|item| item.status == Status::Running || self.restore_stage().exists())
            .map(|item| Job::Restore(item.id))
    }

    fn pending(&self) -> Option<Job> {
        let catalog = self.state();
        if let Some(restore) = &catalog.restore
            && restore.status == Status::Running
        {
            return Some(Job::Restore(restore.id));
        }
        catalog
            .records
            .iter()
            .find(|item| item.status == Status::Running)
            .map(|item| Job::Create(item.id))
    }

    fn schedule(&self) {
        if self.clustered || self.logs.starts_with(&self.data) || self.data.starts_with(&self.logs)
        {
            return;
        }
        let due = {
            let catalog = self.state();
            let Some(timezone) = catalog.settings.timezone.parse::<Tz>().ok() else {
                return;
            };
            let now = Utc::now().with_timezone(&timezone);
            catalog.settings.enabled
                && !catalog.busy()
                && catalog.last_scheduled != Some(now.date_naive())
                && now.hour() == u32::from(catalog.settings.hour)
                && now.minute() == u32::from(catalog.settings.minute)
        };
        if due && let Err(error) = self.enqueue_create(Trigger::Scheduled) {
            tracing::warn!(%error, "登记定时备份失败");
        }
    }

    fn restore_stage(&self) -> PathBuf {
        self.root.join("restore")
    }

    fn find(&self, id: Uuid) -> Option<Record> {
        self.state()
            .records
            .iter()
            .find(|item| item.id == id)
            .cloned()
    }
}

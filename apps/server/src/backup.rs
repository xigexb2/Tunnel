//! 调度同版本备份与恢复，执行前由网关监督器回收业务运行代次。

mod archive;
mod catalog;
mod database;
mod job;
mod restore_files;
mod s3;
mod schedule;
mod service;

use crate::{DatabaseArgs, Driver};
use anyhow::{Context, Result, ensure};
use catalog::{Catalog, Record, Status, Trigger};
use chrono::{DateTime, NaiveDate, Utc};
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::sync::Notify;
use uuid::Uuid;

/// 同一数据卷的备份目录、任务索引和维护调度入口，持有索引的进程级排他锁
pub(crate) struct Backup {
    catalog: Mutex<Catalog>,
    schedule_since: Mutex<DateTime<Utc>>,
    changed: Notify,
    io: tokio::sync::Mutex<()>,
    args: DatabaseArgs,
    data: PathBuf,
    logs: PathBuf,
    root: PathBuf,
    _lock: File,
}

/// 以真实文件状态判断是否还存在首次启动前必须处理的恢复阶段
pub(crate) fn has_restore_stage(data: &Path) -> Result<bool> {
    crate::secret_storage::exists(&data.join(".tunnel-backups/restore"))
}

/// 监督器需要在网关代次退出后处理的维护任务
pub(crate) enum Job {
    Create(Uuid),
    Restore(Uuid),
}

impl Backup {
    /// 主备共用数据卷，候选进程既不打开备份目录排他锁，也不续办单网关恢复。
    pub(crate) fn ensure_cluster_ready(args: &DatabaseArgs) -> Result<()> {
        let data = args.data.resolve()?;
        let root = data.join(".tunnel-backups");
        ensure!(
            !has_restore_stage(&data)?
                && !Catalog::load(&root)?
                    .restore
                    .is_some_and(|item| item.status == Status::Running),
            "备份恢复尚未结束，请先以单网关模式完成恢复"
        );
        Ok(())
    }

    /// 锁定当前卷并载入备份目录。发现异常退出时保留尚待处理的恢复阶段
    pub(crate) fn open(args: DatabaseArgs, logs: &Path) -> Result<Arc<Self>> {
        let schedule_since = Utc::now();
        let data = args.data.resolve()?;
        fs::create_dir_all(&data)?;
        fs::create_dir_all(logs)?;
        let data = data.canonicalize()?;
        let logs = logs.canonicalize()?;
        let root = data.join(".tunnel-backups");
        if !crate::secret_storage::exists(&root)? {
            crate::secret_storage::create_private_directory(&root)?;
            crate::secret_storage::sync_directory(&data)?;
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
            schedule_since: Mutex::new(schedule_since),
            changed: Notify::new(),
            io: tokio::sync::Mutex::new(()),
            args,
            data,
            logs,
            root,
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
        self.update_locked(&mut current, operation)
    }

    fn update_locked<T>(
        &self,
        current: &mut Catalog,
        operation: impl FnOnce(&mut Catalog) -> Result<T>,
    ) -> Result<T> {
        let mut next = current.clone();
        let result = operation(&mut next)?;
        next.save(&self.root)?;
        if schedule::configured(&current.settings) != schedule::configured(&next.settings) {
            *self.schedule_since() = Utc::now();
        }
        *current = next;
        Ok(result)
    }

    fn schedule_since(&self) -> MutexGuard<'_, DateTime<Utc>> {
        self.schedule_since
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn ensure_available(&self) -> Result<()> {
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

    fn enqueue_create(&self) -> Result<Uuid> {
        self.ensure_available()?;
        self.enqueue_create_locked(&mut self.state(), None)
    }

    fn enqueue_create_locked(&self, current: &mut Catalog, day: Option<NaiveDate>) -> Result<Uuid> {
        let id = self.update_locked(current, |catalog| {
            ensure!(!catalog.busy(), "已有备份或恢复任务正在运行");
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
        })?;
        self.changed.notify_one();
        Ok(id)
    }

    /// 单网关等待备份任务，主备模式持续等待且不参与备份调度。
    pub(crate) async fn wait_optional(backup: Option<&Self>) -> Job {
        match backup {
            Some(backup) => backup.wait().await,
            None => std::future::pending().await,
        }
    }

    /// 等待任务登记或调度检查。收到任务后短暂等待，以便管理接口返回受理结果
    async fn wait(&self) -> Job {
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

    /// 识别启动监听前必须续办的恢复或阶段清理任务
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
        if self.ensure_available().is_err() {
            return;
        }
        // 设置生效时间与索引始终按相同顺序持锁，到点判断和登记共享同一份设置。
        let mut current = self.state();
        if current.busy() {
            return;
        }
        let since = *self.schedule_since();
        let due = schedule::due_day(&current.settings, current.last_scheduled, since, Utc::now());
        if let Some(day) = due
            && let Err(error) = self.enqueue_create_locked(&mut current, Some(day))
        {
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

//! 在数据库与网关代次离线后处理备份和恢复，持续保留恢复前的回滚点。

use super::{Backup, Job, Status, archive, database, restore_files::Files, s3};
use crate::{
    Driver,
    secret_storage::{ensure_private_directory, exists, sync_directory},
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{fs, io, path::Path, sync::Arc};
use tunnel_logging::ProcessLog;
use tunnel_storage::{
    Backend,
    maintenance::{self, Endpoint, MaintenanceGuard},
};
use uuid::Uuid;

impl Backup {
    /// 在维护锁和文件日志暂停期间执行任务。回滚未完成时继续保持文件日志停用
    pub(crate) async fn process(self: &Arc<Self>, job: Job, log: &ProcessLog) -> Result<()> {
        let database = match self.lock_database().await {
            Ok(database) => database,
            Err(error) => return self.fail_before_maintenance(job, error),
        };
        if let Err(error) = log.suspend_file() {
            let result = self.fail_before_maintenance(job, error.into());
            drop(database);
            result?;
            return log.resume_file().context("恢复文件日志");
        }
        let result = match job {
            Job::Create(id) => self.run_create(id).await,
            Job::Restore(id) => self.run_restore(id).await,
        };
        drop(database);
        // 待回滚状态下保持文件日志停用，避免在未完成的目录替换中创建活动日志。
        result?;
        log.resume_file().context("恢复文件日志")
    }

    async fn lock_database(&self) -> Result<(MaintenanceGuard, Option<fs::File>)> {
        self.ensure_available()?;
        let backend = match self.args.database {
            Driver::Sqlite => Backend::Sqlite,
            Driver::Mysql => Backend::Mysql,
            Driver::Postgres => Backend::Postgres,
        };
        let (sqlite, gateway) = if matches!(backend, Backend::Sqlite) {
            // 采用与网关启动相同的顺序，先锁监听权，再锁数据库运行权。
            let gateway = tunnel_storage_sqlite::lock_gateway(&self.data).await?;
            let location = tunnel_storage_sqlite::existing_location(&self.data).await?;
            (Some(location), Some(gateway))
        } else {
            (None, None)
        };
        let (url, sqlite_dir) = match &sqlite {
            Some((url, directory)) => (url.as_str(), Some(directory.as_path())),
            None => (self.args.connection_url()?, None),
        };
        let database = maintenance::exclusive(Endpoint {
            url,
            backend,
            sqlite_dir,
        })
        .await
        .context("获取数据库独占维护锁")?;
        Ok((database, gateway))
    }

    fn fail_before_maintenance(&self, job: Job, error: anyhow::Error) -> Result<()> {
        tracing::warn!(%error, "备份维护任务未能开始");
        match job {
            Job::Create(id) => self.update(|catalog| {
                catalog
                    .record_mut(id)?
                    .fail("无法取得维护条件，请查看服务端日志");
                Ok(())
            }),
            Job::Restore(id) => {
                // 中断的恢复可能已经写入数据库，取得独占锁前不允许重开业务入口。
                if exists(&self.restore_stage())? {
                    return Err(error).context("恢复任务仍有待处理阶段");
                }
                self.finish_restore(id, false)
            }
        }
    }

    async fn run_create(self: &Arc<Self>, id: Uuid) -> Result<()> {
        let record = self.find(id).context("备份记录不存在")?;
        let sql = self.root.join(format!("{id}.sql"));
        let path = self.root.join(record.object());
        let result = async {
            database::dump(&self.args, &sql).await?;
            let (size, checksum) = tokio::task::spawn_blocking({
                let this = Arc::clone(self);
                let path = path.clone();
                let sql = sql.clone();
                move || {
                    archive::create(
                        &path,
                        &sql,
                        &this.data,
                        &this.logs,
                        &this.root,
                        this.engine(),
                    )?;
                    checksum(&path)
                }
            })
            .await??;
            self.remove_plain_sql(&sql)?;
            if let Some(config) = &record.s3 {
                s3::Store::new(config)?.put(&record.object(), &path).await?;
            }
            self.update(|catalog| {
                let record = catalog.record_mut(id)?;
                record.status = Status::Completed;
                record.size = size;
                record.sha256 = Some(checksum);
                Ok(())
            })
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(backup = %id, %error, "创建备份失败");
            // 清理失败时保持运行记录，启动时可继续回收未完成任务的明文快照。
            self.remove_plain_sql(&sql)?;
            self.update(|catalog| {
                catalog.record_mut(id)?.fail("备份失败，请查看服务端日志");
                Ok(())
            })?;
            if let Some(config) = &record.s3
                && let Ok(store) = s3::Store::new(config)
            {
                let _ = store.delete(&record.object()).await;
            }
            let _ = fs::remove_file(path);
        } else {
            if record.s3.is_some() {
                let _ = fs::remove_file(path);
            }
            self.expire().await;
        }
        Ok(())
    }

    fn remove_plain_sql(&self, path: &Path) -> Result<()> {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("清理数据库明文快照"),
        }
        sync_directory(&self.root)
    }

    async fn run_restore(self: &Arc<Self>, id: Uuid) -> Result<()> {
        let stage = self.restore_stage();
        let stage_exists = exists(&stage)?;
        if self
            .state()
            .restore
            .as_ref()
            .is_some_and(|item| item.status != Status::Running)
        {
            return self.clear_stage(&stage);
        }
        if stage_exists {
            ensure_private_directory(&stage)?;
        }
        let phases = stage.join("phase");
        if exists(&phases)? {
            ensure!(
                fs::symlink_metadata(&phases)?.is_dir(),
                "恢复阶段路径必须是普通目录"
            );
        }
        if regular_file_exists(&phases.join("finished"))? {
            // 成功标记已经落盘，只收尾清理，不能再用回滚点覆盖恢复后的数据。
            self.resume_files(&stage)?.finish()?;
            self.finish_restore(id, true)?;
            self.clear_stage(&stage)?;
            return Ok(());
        }
        if regular_file_exists(&phases.join("applying"))? {
            // 缺少成功标记时可能只完成了部分替换，从已有回滚点恢复旧状态。
            self.rollback(&stage).await?;
            self.finish_restore(id, false)?;
            self.clear_stage(&stage)?;
            return Ok(());
        }
        if stage_exists {
            self.discard_unapplied_files(&stage)?;
            self.clear_stage(&stage)?;
        }
        crate::secret_storage::create_private_directory(&stage)?;
        fs::create_dir(stage.join("extract"))?;
        fs::create_dir(&phases)?;
        sync_directory(&stage)?;
        sync_directory(&self.root)?;
        let result = self.apply_restore(id, &stage).await;
        let succeeded = result.is_ok();
        match result {
            Ok(files) => {
                mark(&phases, "finished")?;
                files.finish()?;
            }
            Err(error) => {
                tracing::warn!(backup = %id, %error, "备份恢复失败");
                if regular_file_exists(&phases.join("applying"))? {
                    self.rollback(&stage).await?;
                } else {
                    self.discard_unapplied_files(&stage)?;
                }
            }
        }
        self.finish_restore(id, succeeded)?;
        self.clear_stage(&stage)
    }

    async fn apply_restore(self: &Arc<Self>, id: Uuid, stage: &Path) -> Result<Files> {
        let record = self.find(id).context("恢复来源不存在")?;
        let archive_path = if let Some(config) = &record.s3 {
            let path = stage.join("source.tar.gz");
            s3::Store::new(config)?
                .get(&record.object(), &path, record.size)
                .await?;
            path
        } else {
            self.root.join(record.object())
        };
        let extracted = stage.join("extract");
        let files = tokio::task::spawn_blocking({
            let this = Arc::clone(self);
            let extracted = extracted.clone();
            move || {
                let digest = record.sha256.as_deref().context("备份归档缺少摘要")?;
                archive::extract(
                    &archive_path,
                    &extracted,
                    this.engine(),
                    record.size,
                    digest,
                )?;
                Files::prepare(&this.data, &this.logs, &this.root, &extracted)
            }
        })
        .await??;
        database::dump(&self.args, &stage.join("rollback.sql")).await?;
        // 回滚 SQL 的文件名必须先落盘，进入应用阶段后才能覆盖现有数据库。
        sync_directory(stage)?;
        mark(&stage.join("phase"), "applying")?;
        database::restore(&self.args, &extracted.join("database.sql")).await?;
        files.apply()?;
        Ok(files)
    }

    async fn rollback(&self, stage: &Path) -> Result<()> {
        let files = self.resume_files(stage)?;
        files.rollback().context("恢复原文件失败，继续保留回滚点")?;
        database::restore(&self.args, &stage.join("rollback.sql"))
            .await
            .context("恢复原数据库失败，继续保留回滚点")?;
        files.finish()?;
        Ok(())
    }

    fn resume_files(&self, stage: &Path) -> Result<Files> {
        Files::resume(&self.data, &self.logs, &self.root, &stage.join("extract"))
    }

    fn discard_unapplied_files(&self, stage: &Path) -> Result<()> {
        if regular_file_exists(&stage.join("extract/files.json"))? {
            let files = self.resume_files(stage)?;
            files.rollback()?;
            files.finish()?;
        }
        Ok(())
    }

    fn finish_restore(&self, id: Uuid, success: bool) -> Result<()> {
        self.update(|catalog| {
            catalog.restore = Some(super::catalog::Restore {
                id,
                status: if success {
                    Status::Completed
                } else {
                    Status::Failed
                },
                error: (!success).then(|| "恢复失败，请查看服务端日志".to_owned()),
            });
            Ok(())
        })
    }

    fn clear_stage(&self, stage: &Path) -> Result<()> {
        ensure_private_directory(stage)?;
        fs::remove_dir_all(stage)?;
        sync_directory(&self.root)
    }

    /// 先移除本地或 S3 对象，再持久化删除对应任务记录
    pub(super) async fn delete_record(&self, record: &super::Record) -> Result<()> {
        if record.status == Status::Completed {
            if let Some(config) = &record.s3 {
                s3::Store::new(config)?.delete(&record.object()).await?;
            } else {
                match fs::remove_file(self.root.join(record.object())) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        self.update(|catalog| {
            catalog.records.retain(|item| item.id != record.id);
            Ok(())
        })
    }

    async fn expire(&self) {
        let (records, cutoff) = {
            let catalog = self.state();
            let cutoff = chrono::Utc::now().timestamp()
                - i64::from(catalog.settings.retention_days) * 86_400;
            (catalog.records.clone(), cutoff)
        };
        for record in records.iter().filter(|record| record.created_at < cutoff) {
            if let Err(error) = self.delete_record(record).await {
                tracing::warn!(backup = %record.id, %error, "清理过期备份失败");
            }
        }
    }
}

fn checksum(path: &Path) -> Result<(u64, String)> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(metadata.is_file(), "备份路径必须是普通文件");
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let size = io::copy(&mut file, &mut hash)?;
    Ok((size, format!("{:x}", hash.finalize())))
}

fn mark(directory: &Path, phase: &str) -> Result<()> {
    tunnel_pki::write_new(&directory.join(phase), b"1")?;
    sync_directory(directory)
}

fn regular_file_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(metadata.is_file(), "恢复阶段记录必须是普通文件");
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).context("读取恢复阶段记录"),
    }
}

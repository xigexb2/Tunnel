//! 在数据库与网关代次离线后处理备份和恢复，持续保留恢复前的回滚点。

use super::{Backup, Job, Status, archive, database, restore_files::Files, s3};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{fs, io, path::Path, sync::Arc};
use tunnel_logging::ProcessLog;
use uuid::Uuid;

impl Backup {
    pub(crate) async fn process(self: &Arc<Self>, job: Job, log: &ProcessLog) -> Result<()> {
        if let Err(error) = log.suspend_file() {
            log.resume_file()?;
            return Err(error.into());
        }
        let result = match job {
            Job::Create(id) => self.run_create(id).await,
            Job::Restore(id) => self.run_restore(id).await,
        };
        log.resume_file()?;
        result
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
        let _ = fs::remove_file(sql);
        if let Err(error) = result {
            tracing::warn!(backup = %id, %error, "创建备份失败");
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

    async fn run_restore(self: &Arc<Self>, id: Uuid) -> Result<()> {
        let stage = self.restore_stage();
        if self
            .state()
            .restore
            .as_ref()
            .is_some_and(|item| item.status != Status::Running)
        {
            return self.clear_stage(&stage);
        }
        let phases = stage.join("phase");
        if phases.join("finished").is_file() {
            self.resume_files(&stage)?.finish()?;
            self.finish_restore(id, true)?;
            self.clear_stage(&stage)?;
            return Ok(());
        }
        if phases.join("applying").is_file() {
            self.rollback(&stage).await?;
            self.finish_restore(id, false)?;
            self.clear_stage(&stage)?;
            return Ok(());
        }
        if stage.exists() {
            self.discard_unapplied_files(&stage)?;
            self.clear_stage(&stage)?;
        }
        crate::secret_storage::create_private_directory(&stage)?;
        fs::create_dir(stage.join("extract"))?;
        fs::create_dir(&phases)?;
        let result = self.apply_restore(id, &stage).await;
        let succeeded = result.is_ok();
        match result {
            Ok(files) => {
                mark(&phases, "finished")?;
                files.finish()?;
            }
            Err(error) => {
                tracing::warn!(backup = %id, %error, "备份恢复失败");
                if phases.join("applying").is_file() {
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
                let (size, actual) = checksum(&archive_path)?;
                ensure!(
                    size == record.size && record.sha256.as_deref() == Some(actual.as_str()),
                    "备份归档与已登记摘要不一致"
                );
                archive::extract(&archive_path, &extracted, this.engine())?;
                Files::prepare(&this.data, &this.logs, &this.root, &extracted)
            }
        })
        .await??;
        database::dump(&self.args, &stage.join("rollback.sql")).await?;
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
        if stage.join("extract/files.json").is_file() {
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
        crate::secret_storage::ensure_private_directory(stage)?;
        fs::remove_dir_all(stage)?;
        crate::secret_storage::sync_directory(&self.root)
    }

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
    crate::secret_storage::sync_directory(directory)
}

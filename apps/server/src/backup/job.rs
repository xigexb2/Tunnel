//! 网关离线后执行数据库备份及覆盖恢复，并用外部日志恢复中断的任务。

use super::{
    Backup, JOURNAL, Job, Record, Status, archive,
    catalog::{Catalog, Restore},
    database, s3,
};
use crate::{
    Driver,
    secret_storage::{create_private_directory, ensure_private_directory, exists, sync_directory},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Arc,
};
use tunnel_storage::{
    Backend,
    maintenance::{self, Endpoint, MaintenanceGuard},
};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Prepared,
    Applying,
    Finished,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    id: Uuid,
    target: String,
    phase: Phase,
}

impl Backup {
    /// 首次开启业务连接之前，续办外部日志中登记的回滚或清理工作。
    pub(crate) fn interrupted_restore(&self) -> Result<Option<Job>> {
        Ok(self.read_journal()?.map(|journal| Job::Restore(journal.id)))
    }

    /// 在数据库独占维护锁下执行跨进程的备份或恢复。
    pub(crate) async fn process(self: &Arc<Self>, job: Job) -> Result<()> {
        let _guard = self.io.lock().await;
        let mut database = self.lock_database().await?;
        match job {
            Job::Create(id) => self.run_create(id, &mut database).await,
            Job::Restore(id) => self.run_restore(id, &mut database).await,
        }
    }

    async fn lock_database(&self) -> Result<MaintenanceGuard> {
        let backend = match self.args.database {
            Driver::Sqlite => {
                let data = self.args.data.resolve()?;
                // 监督器已持有网关锁，此处只收拢独立管理命令的数据库连接。
                let (url, dir) = tunnel_storage_sqlite::recovery_location(&data).await?;
                return maintenance::exclusive(Endpoint {
                    url: &url,
                    backend: Backend::Sqlite,
                    sqlite_dir: Some(dir.as_path()),
                })
                .await
                .context("获取 SQLite 独占维护锁");
            }
            Driver::Mysql => Backend::Mysql,
            Driver::Postgres => Backend::Postgres,
        };
        maintenance::exclusive(Endpoint {
            url: self.args.connection_url()?,
            backend,
            sqlite_dir: None,
        })
        .await
        .context("获取数据库独占维护锁")
    }

    async fn run_create(&self, id: Uuid, database: &mut MaintenanceGuard) -> Result<()> {
        let mut catalog = Catalog::load_locked(database).await?;
        let record = catalog.record_mut(id)?.clone();
        ensure!(record.status == Status::Running, "备份任务未处于运行状态");
        let sql = self.export_sql(id);
        let path = self.root.join(record.object());
        let result = async {
            database::dump(&self.args, &sql).await?;
            let (size, checksum) = tokio::task::spawn_blocking({
                let engine = self.engine();
                let path = path.clone();
                let sql = sql.clone();
                move || {
                    archive::create(&path, &sql, engine)?;
                    checksum(&path)
                }
            })
            .await??;
            self.remove_plain_sql(&sql)?;
            if let Some(config) = &record.s3 {
                s3::Store::new(config)?.put(&record.object(), &path).await?;
            }
            Ok::<_, anyhow::Error>((size, checksum))
        }
        .await;
        match result {
            Ok((size, checksum)) => {
                let current = catalog.record_mut(id)?;
                current.status = Status::Completed;
                current.size = size;
                current.sha256 = Some(checksum);
                database.set_backup_catalog(&catalog.encode()?).await?;
                if record.s3.is_some() {
                    self.remove_plain_sql(&path)?;
                }
                if self.expire(&mut catalog).await {
                    database.set_backup_catalog(&catalog.encode()?).await?;
                }
            }
            Err(error) => {
                tracing::warn!(backup = %id, %error, "创建备份失败");
                self.remove_plain_sql(&sql)?;
                if let Err(error) = self.remove_artifact(&record).await {
                    tracing::warn!(backup = %id, %error, "清理失败的备份归档失败");
                }
                catalog.record_mut(id)?.fail("备份失败，请查看服务端日志");
                database.set_backup_catalog(&catalog.encode()?).await?;
            }
        }
        Ok(())
    }

    async fn run_restore(&self, id: Uuid, database: &mut MaintenanceGuard) -> Result<()> {
        let stage = self.stage(id);
        let target = self.target()?;
        if let Some(journal) = self.read_journal()? {
            ensure!(
                journal.id == id && journal.target == target,
                "未完成恢复对应另一数据库"
            );
            match journal.phase {
                Phase::Finished => return self.clear_restore(&stage),
                Phase::Applying => return self.rollback(id, &stage, &target, database).await,
                Phase::Prepared => self.clear_restore(&stage)?,
            }
        }
        let mut prior = Catalog::load_locked(database).await?;
        let record = prior.record_mut(id)?.clone();
        ensure!(record.status == Status::Completed, "只能恢复已完成的备份");
        self.mark(id, &target, Phase::Prepared)?;
        let result = self
            .apply_restore(&record, &stage, &target, &prior, database)
            .await;
        if let Err(error) = result {
            tracing::warn!(backup = %id, %error, "备份恢复失败");
            match self.read_journal()?.map(|journal| journal.phase) {
                Some(Phase::Applying) => return self.rollback(id, &stage, &target, database).await,
                Some(Phase::Finished) => {
                    sync_directory(&self.root)?;
                    return self.clear_restore(&stage);
                }
                _ => {}
            }
            finish_restore(&mut prior, id, false);
            database.set_backup_catalog(&prior.encode()?).await?;
            self.mark(id, &target, Phase::Finished)?;
        }
        self.clear_restore(&stage)
    }

    async fn apply_restore(
        &self,
        record: &Record,
        stage: &Path,
        target: &str,
        prior: &Catalog,
        database: &mut MaintenanceGuard,
    ) -> Result<()> {
        create_private_directory(stage)?;
        sync_directory(&self.root)?;
        let archive_path = if let Some(config) = &record.s3 {
            let path = stage.join("source.tar.gz");
            s3::Store::new(config)?
                .get(&record.object(), &path, record.size)
                .await?;
            path
        } else {
            self.root.join(record.object())
        };
        let digest = record.sha256.clone().context("备份归档缺少摘要")?;
        let size = record.size;
        let engine = self.engine();
        let extraction = stage.to_owned();
        tokio::task::spawn_blocking(move || {
            archive::extract(&archive_path, &extraction, engine, size, &digest)
        })
        .await??;
        database::dump(&self.args, &stage.join("rollback.sql")).await?;
        // 回滚 SQL 和阶段记录均落盘后，才允许写入目标数据库。
        sync_directory(stage)?;
        self.mark(record.id, target, Phase::Applying)?;
        database::restore(&self.args, &stage.join(archive::DATABASE)).await?;
        let mut restored = Catalog::load_locked(database).await?;
        // 策略和应用数据回到备份时点，独立归档索引继续描述现存对象。
        restored.records = prior.records.clone();
        restored.last_scheduled = prior.last_scheduled;
        restored.schedule_changed_at = Some(chrono::Utc::now());
        finish_restore(&mut restored, record.id, true);
        database.set_backup_catalog(&restored.encode()?).await?;
        self.mark(record.id, target, Phase::Finished)
    }

    async fn rollback(
        &self,
        id: Uuid,
        stage: &Path,
        target: &str,
        database: &mut MaintenanceGuard,
    ) -> Result<()> {
        ensure_private_directory(stage)?;
        database::restore(&self.args, &stage.join("rollback.sql"))
            .await
            .context("恢复原数据库失败，继续保留回滚点")?;
        let mut prior = Catalog::load_locked(database).await?;
        finish_restore(&mut prior, id, false);
        database.set_backup_catalog(&prior.encode()?).await?;
        self.mark(id, target, Phase::Finished)?;
        self.clear_restore(stage)
    }

    fn target(&self) -> Result<String> {
        let mut fingerprint = Sha256::new();
        fingerprint.update(self.engine().as_bytes());
        if matches!(self.args.database, Driver::Sqlite) {
            let data = self.args.data.resolve()?.canonicalize()?;
            fingerprint.update(data.as_os_str().as_encoded_bytes());
        } else {
            fingerprint.update(self.args.connection_url()?.as_bytes());
            if matches!(self.args.database, Driver::Postgres) {
                // libpq 和 SQLx 都可能根据环境变量选择数据库，恢复时必须沿用相同配置。
                for name in ["PGHOST", "PGHOSTADDR", "PGPORT", "PGDATABASE", "PGUSER"] {
                    if let Some(value) = std::env::var_os(name) {
                        let bytes = value.as_encoded_bytes();
                        fingerprint.update(name.as_bytes());
                        fingerprint.update(bytes.len().to_be_bytes());
                        fingerprint.update(bytes);
                    }
                }
            }
        }
        Ok(format!("{:x}", fingerprint.finalize()))
    }

    fn stage(&self, id: Uuid) -> PathBuf {
        self.root.join(format!("restore-{id}"))
    }

    fn read_journal(&self) -> Result<Option<Journal>> {
        let path = self.root.join(JOURNAL);
        if !exists(&path)? {
            return Ok(None);
        }
        let metadata = fs::symlink_metadata(&path)?;
        ensure!(
            metadata.is_file() && metadata.len() <= 1024,
            "恢复日志格式无效"
        );
        let mut value = Vec::new();
        fs::File::open(path)?.take(1025).read_to_end(&mut value)?;
        Ok(Some(serde_json::from_slice(&value)?))
    }

    fn mark(&self, id: Uuid, target: &str, phase: Phase) -> Result<()> {
        let pending = self.root.join("restore.pending");
        self.remove_plain_sql(&pending)?;
        tunnel_pki::write_new(
            &pending,
            &serde_json::to_vec(&Journal {
                id,
                target: target.into(),
                phase,
            })?,
        )?;
        fs::rename(pending, self.root.join(JOURNAL))?;
        sync_directory(&self.root)
    }

    fn clear_restore(&self, stage: &Path) -> Result<()> {
        if exists(stage)? {
            ensure_private_directory(stage)?;
            fs::remove_dir_all(stage)?;
            sync_directory(&self.root)?;
        }
        self.remove_plain_sql(&self.root.join(JOURNAL))
    }

    pub(super) fn remove_plain_sql(&self, path: &Path) -> Result<()> {
        match fs::remove_file(path) {
            Ok(()) => sync_directory(&self.root),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).context("清理暂存文件"),
        }
    }

    pub(super) async fn remove_artifact(&self, record: &Record) -> Result<()> {
        let name = record.object();
        self.remove_plain_sql(&self.root.join(&name))?;
        if let Some(config) = &record.s3 {
            s3::Store::new(config)?.delete(&name).await?;
        }
        Ok(())
    }

    async fn expire(&self, catalog: &mut Catalog) -> bool {
        let cutoff =
            chrono::Utc::now().timestamp() - i64::from(catalog.settings.retention_days) * 86_400;
        let mut removed = false;
        let mut keep = Vec::with_capacity(catalog.records.len());
        for record in std::mem::take(&mut catalog.records) {
            if record.created_at < cutoff {
                match self.remove_artifact(&record).await {
                    Ok(()) => {
                        removed = true;
                        continue;
                    }
                    Err(error) => tracing::warn!(backup = %record.id, %error, "清理过期备份失败"),
                }
            }
            keep.push(record);
        }
        catalog.records = keep;
        removed
    }
}

fn finish_restore(catalog: &mut Catalog, id: Uuid, success: bool) {
    catalog.restore = Some(Restore {
        id,
        status: if success {
            Status::Completed
        } else {
            Status::Failed
        },
        error: (!success).then(|| "恢复失败，请查看服务端日志".to_owned()),
    });
}

fn checksum(path: &Path) -> Result<(u64, String)> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(metadata.is_file(), "备份路径必须是普通文件");
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let size = io::copy(&mut file, &mut hash)?;
    Ok((size, format!("{:x}", hash.finalize())))
}

//! 网关离线后执行覆盖恢复，并用外部日志恢复中断的任务。

use super::{
    Backup, JOURNAL, Record, Status, archive,
    catalog::{Catalog, Restore},
    cold_restore::sql,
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
    pub(crate) fn interrupted_restore(&self) -> Result<Option<Uuid>> {
        Ok(self.read_journal()?.map(|journal| journal.id))
    }

    /// 在数据库独占维护锁下执行恢复。
    pub(crate) async fn process_restore(&self, id: Uuid) -> Result<()> {
        let _guard = self.io.lock().await;
        let mut database = self.lock_database().await?;
        self.run_restore(id, &mut database).await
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

    async fn run_restore(&self, id: Uuid, database: &mut MaintenanceGuard) -> Result<()> {
        let stage = self.stage(id);
        let target = self.target()?;
        let journal = self.read_journal()?;
        if let Some(journal) = &journal {
            ensure!(
                journal.id == id && journal.target == target,
                "未完成恢复对应另一数据库"
            );
            match journal.phase {
                Phase::Finished => return self.clear_restore(&stage),
                Phase::Applying => return self.rollback(id, &stage, &target, database).await,
                Phase::Prepared => {}
            }
        }
        let mut prior = Catalog::load_locked(database)
            .await
            .context("无法核对恢复前的数据库。如果原版本仍有恢复任务，请先使用原版本完成恢复")?;
        let requested = prior
            .restore
            .as_ref()
            .is_some_and(|task| task.id == id && task.status == Status::Running);
        if journal.is_some() {
            // 写回失败状态后也可能中断。只清理已结束任务的暂存文件，禁止再次覆盖。
            if !requested {
                return self.clear_restore(&stage);
            }
            self.clear_stage(&stage)?;
        }
        ensure!(requested, "数据库中没有对应的待执行恢复任务");
        let record = prior.record_mut(id)?.clone();
        ensure!(record.status == Status::Completed, "只能恢复已完成的备份");
        self.mark(id, &target, Phase::Prepared)?;
        tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", backup = %id, "开始下载并校验恢复归档");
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
        let config = record.object_storage().context("仅支持从 S3 恢复备份")?;
        let archive_path = stage.join("source.tar.gz");
        s3::Store::new(config)?
            .get(&record.object(), &archive_path, record.size)
            .await?;
        let digest = record.sha256.clone().context("备份归档缺少摘要")?;
        let size = record.size;
        let engine = self.engine();
        let backend = self.restore_backend();
        let extraction = stage.to_owned();
        tokio::task::spawn_blocking(move || {
            archive::extract(&archive_path, &extraction, engine, size, &digest)?;
            sql::validate(&extraction.join(archive::DATABASE), backend)
        })
        .await??;
        database::dump(&self.args, &stage.join("rollback.sql")).await?;
        self.validate_rollback(stage).await?;
        // 回滚 SQL 和阶段记录均落盘后，才允许写入目标数据库。
        sync_directory(stage)?;
        self.mark(record.id, target, Phase::Applying)?;
        tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", backup = %record.id, "归档校验完成，开始恢复数据库");
        database::restore(&self.args, &stage.join(archive::DATABASE)).await?;
        let mut restored = Catalog::load_locked(database).await?;
        // 策略和应用数据回到备份时点，独立归档索引继续描述现存对象。
        restored.records = prior.records.clone();
        restored.last_scheduled = prior.last_scheduled;
        restored.schedule_changed_at = Some(chrono::Utc::now());
        finish_restore(&mut restored, record.id, true);
        database.set_backup_catalog(&restored.encode()?).await?;
        self.mark(record.id, target, Phase::Finished)?;
        tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", backup = %record.id, "备份恢复已完成");
        Ok(())
    }

    async fn rollback(
        &self,
        id: Uuid,
        stage: &Path,
        target: &str,
        database: &mut MaintenanceGuard,
    ) -> Result<()> {
        ensure_private_directory(stage)?;
        self.validate_rollback(stage).await?;
        tracing::warn!(target: "tunnel_console::server", runtime_event = "console.step", backup = %id, "开始回滚未完成的备份恢复");
        database::restore(&self.args, &stage.join("rollback.sql"))
            .await
            .context("恢复原数据库失败，继续保留回滚点")?;
        let mut prior = Catalog::load_locked(database).await?;
        finish_restore(&mut prior, id, false);
        database.set_backup_catalog(&prior.encode()?).await?;
        self.mark(id, target, Phase::Finished)?;
        tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", backup = %id, "数据库已回滚到恢复前的状态");
        self.clear_restore(stage)
    }

    fn restore_backend(&self) -> Backend {
        match self.args.database {
            Driver::Sqlite => Backend::Sqlite,
            Driver::Mysql => Backend::Mysql,
            Driver::Postgres => Backend::Postgres,
        }
    }

    /// 覆盖前确认回滚点可用。进程重启后再次检查，避免将旧版回滚点写入新库。
    async fn validate_rollback(&self, stage: &Path) -> Result<()> {
        let path = stage.join("rollback.sql");
        let backend = self.restore_backend();
        tokio::task::spawn_blocking(move || sql::validate(&path, backend))
            .await?
            .context("回滚点与当前数据库格式不匹配或已损坏。旧版本中断的恢复须使用原版本完成")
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
        Ok(data_encoding::HEXLOWER.encode(&fingerprint.finalize()))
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
        self.clear_stage(stage)?;
        self.remove_plain_sql(&self.root.join(JOURNAL))
    }

    fn clear_stage(&self, stage: &Path) -> Result<()> {
        if exists(stage)? {
            ensure_private_directory(stage)?;
            fs::remove_dir_all(stage)?;
            sync_directory(&self.root)?;
        }
        Ok(())
    }

    pub(super) fn remove_plain_sql(&self, path: &Path) -> Result<()> {
        match fs::remove_file(path) {
            Ok(()) => sync_directory(&self.root),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).context("清理暂存文件"),
        }
    }

    pub(super) async fn remove_artifact(&self, record: &Record) -> Result<()> {
        let config = record
            .object_storage()
            .context("历史本地备份记录仅可查看")?;
        s3::Store::new(config)?.delete(&record.object()).await
    }

    pub(super) async fn expire(&self, catalog: &mut Catalog) -> bool {
        let cutoff =
            chrono::Utc::now().timestamp() - i64::from(catalog.settings.retention_days) * 86_400;
        let mut removed = false;
        let mut keep = Vec::with_capacity(catalog.records.len());
        for record in std::mem::take(&mut catalog.records) {
            if record.created_at < cutoff && record.object_storage().is_some() {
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

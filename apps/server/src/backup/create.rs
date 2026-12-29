//! 在当前网关代次内导出并发布备份，覆盖恢复由维护窗口处理。

use super::{Backup, Job, Record, Status, archive, catalog::Catalog, database, s3};
use crate::secret_storage::{
    create_private_directory, ensure_private_directory, exists, sync_directory,
};
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tunnel_storage::Database;
use uuid::Uuid;

const RETRY_DELAY: Duration = Duration::from_secs(15);
const UPLOAD_LIMIT: Duration = Duration::from_secs(3600);
const EXPORT_SQL: &str = "database.sql";
const EXPORT_ARCHIVE: &str = "archive.tar.gz";

impl Backup {
    /// 单个备份任务占用运行中的目录记录，恢复请求才能结束本代次。
    pub(crate) async fn run(&self, db: &Database) -> Uuid {
        loop {
            match self.wait(db).await {
                Job::Create(id) => {
                    if let Err(error) = self.run_create(db, id).await {
                        tracing::warn!(backup = %id, %error, "备份任务暂不可执行");
                        sleep(RETRY_DELAY).await;
                    }
                }
                Job::Restore(id) => return id,
            }
        }
    }

    async fn run_create(&self, db: &Database, id: Uuid) -> Result<()> {
        let mut catalog = Catalog::load(db).await?;
        let record = catalog.record_mut(id)?.clone();
        ensure!(record.status == Status::Running, "备份任务未处于运行状态");
        let started = Instant::now();
        tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", backup = %id, "开始导出数据库备份");
        let result = self.create_archive(db, &record).await;
        if let Err(error) = &result {
            tracing::warn!(backup = %id, %error, "创建备份失败");
        }
        // 保留已经完成的归档和摘要，数据库暂时失败时只重试发布索引。
        loop {
            let outcome = {
                let _guard = self.io.lock().await;
                self.update(db, |catalog| {
                    let current = catalog.record_mut(id)?;
                    if let Ok((size, checksum)) = &result {
                        current.status = Status::Completed;
                        current.size = *size;
                        current.sha256 = Some(checksum.clone());
                    } else {
                        current.fail("备份失败，请查看服务端日志");
                    }
                    Ok(())
                })
                .await
            };
            match outcome {
                Ok(()) => break,
                Err(error) => {
                    tracing::warn!(backup = %id, %error, "提交备份结果失败，等待重试");
                    sleep(RETRY_DELAY).await;
                }
            }
        }
        self.telemetry.finished(id, started.elapsed());
        if let Ok((size, _)) = result {
            tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", backup = %id, size, elapsed_ms = started.elapsed().as_millis() as u64, "备份已上传并登记");
            if let Err(error) = self.prune(db).await {
                tracing::warn!(backup = %id, %error, "清理过期备份目录失败");
            }
        } else {
            tracing::warn!(target: "tunnel_console::server", runtime_event = "console.step", backup = %id, "备份失败，已登记失败状态");
        }
        Ok(())
    }

    async fn create_archive(&self, db: &Database, record: &Record) -> Result<(u64, String)> {
        let store = s3::Store::new(record.object_storage().context("备份记录没有 S3 目标")?)?;
        db.ensure_online_backup().await?;
        let stage = Arc::new(CaptureDirectory::open(self.capture(record.id))?);
        database::dump(&self.args, &stage.0.join(EXPORT_SQL)).await?;
        let engine = self.engine();
        let stop = CancellationToken::new();
        let _cancel = stop.clone().drop_guard();
        let digest = tokio::task::spawn_blocking({
            // 保留目录所有权直到阻塞任务关闭归档句柄，支持 Windows 上的取消清理。
            let stage = stage.clone();
            move || {
                archive::create(
                    &stage.0.join(EXPORT_ARCHIVE),
                    &stage.0.join(EXPORT_SQL),
                    engine,
                    &stop,
                )
            }
        })
        .await??;
        fs::remove_file(stage.0.join(EXPORT_SQL)).context("清理明文备份 SQL 失败")?;
        let name = record.object();
        let path = stage.0.join(EXPORT_ARCHIVE);
        tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", backup = %record.id, "备份归档完成，开始上传对象存储");
        let uploaded = timeout(UPLOAD_LIMIT, store.put(&name, &path))
            .await
            .context("上传 S3 备份超过总时限")
            .and_then(|result| result);
        if uploaded.is_err()
            && let Err(error) = store.delete(&name).await
        {
            tracing::warn!(backup = %record.id, %error, "清理上传失败的备份对象失败");
        }
        uploaded.map(|()| digest)
    }

    async fn prune(&self, db: &Database) -> Result<()> {
        let _guard = self.io.lock().await;
        let mut catalog = Catalog::load(db).await?;
        // 其他后台任务尚未开始，若请求已登记新的任务则在后续成功归档时清理。
        if !catalog.busy() && self.expire(&mut catalog).await {
            catalog.save(db).await?;
            tracing::info!(target: "tunnel_console::server", runtime_event = "console.step", "已清理过期备份索引");
        }
        Ok(())
    }

    fn capture(&self, id: Uuid) -> PathBuf {
        self.root.join(format!("export-{id}"))
    }

    pub(super) fn clear_capture(&self, id: Uuid) -> Result<()> {
        delete_capture(&self.capture(id))
    }
}

/// 导出目录由正在使用它的任务共同持有，最后一个持有者退出时清理本地文件。
struct CaptureDirectory(PathBuf);

impl CaptureDirectory {
    fn open(path: PathBuf) -> Result<Self> {
        create_private_directory(&path).context("创建备份暂存目录失败")?;
        let directory = Self(path);
        sync_directory(directory.0.parent().context("缺少备份暂存父目录")?)?;
        Ok(directory)
    }
}

impl Drop for CaptureDirectory {
    fn drop(&mut self) {
        if let Err(error) = delete_capture(&self.0) {
            tracing::warn!(%error, "清理备份暂存目录失败");
        }
    }
}

fn delete_capture(path: &Path) -> Result<()> {
    if exists(path)? {
        ensure_private_directory(path)?;
        fs::remove_dir_all(path).context("移除备份暂存目录")?;
        sync_directory(path.parent().context("缺少备份暂存父目录")?)?;
    }
    Ok(())
}

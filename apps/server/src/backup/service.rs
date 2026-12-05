//! 管理端备份服务只返回公开状态与按记录授权的归档流。

use super::{
    Backup, Status, Trigger,
    catalog::{Restore, Settings},
    s3,
};
use anyhow::{Result, ensure};
use axum::body::Body;
use serde_json::{Value, json};
use tokio_util::io::ReaderStream;
use tunnel_management::backup::{
    BackupDownload, BackupError, BackupFuture, BackupService, S3Settings,
};
use uuid::Uuid;

pub(super) fn s3_config(input: S3Settings, saved: Option<&s3::Config>) -> Result<s3::Config> {
    let same_destination = |old: &&s3::Config| {
        old.endpoint == input.endpoint
            && old.region == input.region
            && old.bucket == input.bucket
            && old.access_key_id == input.access_key_id
    };
    let secret = input
        .secret_access_key
        .as_ref()
        .filter(|value| !value.is_empty())
        .map(|value| value.as_str().to_owned())
        .or_else(|| {
            saved
                .filter(same_destination)
                .map(|old| old.secret_access_key.clone())
        })
        .unwrap_or_default();
    ensure!(!secret.is_empty(), "请填写 S3 访问密钥");
    let config = s3::Config {
        endpoint: input.endpoint,
        region: input.region,
        bucket: input.bucket,
        prefix: input.prefix,
        access_key_id: input.access_key_id,
        secret_access_key: secret,
        path_style: input.path_style,
    };
    s3::Store::new(&config)?;
    Ok(config)
}

impl BackupService for Backup {
    fn snapshot(&self) -> BackupFuture<'_, Value> {
        Box::pin(async { Ok(self.state().snapshot()) })
    }

    fn save(&self, input: tunnel_management::backup::BackupSettings) -> BackupFuture<'_, Value> {
        Box::pin(async move {
            let _guard = self.io.lock().await;
            let settings = Settings::from_input(input, self.state().settings.s3.as_ref())
                .map_err(|_| BackupError::Invalid("备份存储配置无效，请检查 S3 参数和访问密钥"))?;
            self.update(|catalog| {
                catalog.settings = settings;
                Ok(catalog.settings.public())
            })
            .map_err(|_| BackupError::Internal)
        })
    }

    fn test(&self, input: S3Settings) -> BackupFuture<'_, Value> {
        Box::pin(async move {
            let config = s3_config(input, self.state().settings.s3.as_ref())
                .map_err(|_| BackupError::Invalid("S3 存储配置无效"))?;
            let store = s3::Store::new(&config).map_err(|_| BackupError::Internal)?;
            store
                .test()
                .await
                .map_err(|_| BackupError::Unavailable("S3 连接或读写测试失败"))?;
            Ok(json!({"ok": true}))
        })
    }

    fn create(&self) -> BackupFuture<'_, Value> {
        Box::pin(async {
            check(self)?;
            let _guard = self.io.lock().await;
            if self.state().busy() {
                return Err(BackupError::Conflict("已有备份或恢复任务正在运行"));
            }
            let id = self
                .enqueue_create(Trigger::Manual)
                .map_err(|_| BackupError::Internal)?;
            Ok(json!({"id": id, "status": "running"}))
        })
    }

    fn restore(&self, id: Uuid) -> BackupFuture<'_, Value> {
        Box::pin(async move {
            check(self)?;
            let _guard = self.io.lock().await;
            if self.state().busy() {
                return Err(BackupError::Conflict("已有备份或恢复任务正在运行"));
            }
            if self.find(id).ok_or(BackupError::NotFound)?.status != Status::Completed {
                return Err(BackupError::Conflict("请选择已完成的备份"));
            }
            self.update(|catalog| {
                ensure!(!catalog.busy(), "已有备份或恢复任务正在运行");
                catalog.restore = Some(Restore {
                    id,
                    status: Status::Running,
                    error: None,
                });
                Ok(())
            })
            .map_err(|_| BackupError::Conflict("已有备份或恢复任务正在运行"))?;
            self.changed.notify_one();
            Ok(json!({"id": id, "status": "running"}))
        })
    }

    fn remove(&self, id: Uuid) -> BackupFuture<'_, Value> {
        Box::pin(async move {
            let _guard = self.io.lock().await;
            if self.state().busy() {
                return Err(BackupError::Conflict("任务运行时无法删除备份"));
            }
            let record = self.find(id).ok_or(BackupError::NotFound)?;
            self.delete_record(&record)
                .await
                .map_err(|_| BackupError::Unavailable("删除备份失败"))?;
            Ok(json!({"ok": true}))
        })
    }

    fn download(&self, id: Uuid) -> BackupFuture<'_, BackupDownload> {
        Box::pin(async move {
            let _guard = self.io.lock().await;
            let record = self.find(id).ok_or(BackupError::NotFound)?;
            if record.status != Status::Completed {
                return Err(BackupError::Conflict("请选择已完成的备份"));
            }
            let body = if let Some(config) = &record.s3 {
                s3::Store::new(config)
                    .map_err(|_| BackupError::Internal)?
                    .download(&record.object(), record.size)
                    .await
                    .map_err(|_| BackupError::Unavailable("读取 S3 备份失败"))?
            } else {
                let file = tokio::fs::File::open(self.root.join(record.object()))
                    .await
                    .map_err(|_| BackupError::Unavailable("读取本地备份失败"))?;
                if file
                    .metadata()
                    .await
                    .map_err(|_| BackupError::Internal)?
                    .len()
                    != record.size
                {
                    return Err(BackupError::Unavailable("备份文件大小不匹配"));
                }
                Body::from_stream(ReaderStream::new(file))
            };
            Ok(BackupDownload {
                filename: record.filename,
                size: record.size,
                body,
            })
        })
    }
}

fn check(backup: &Backup) -> Result<(), BackupError> {
    backup
        .ensure_available()
        .map_err(|_| BackupError::Unavailable("完整备份与恢复需要单网关及独立的数据、日志目录"))
}

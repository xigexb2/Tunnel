//! 管理端备份服务只返回公开状态与按记录授权的归档流。

use super::{Backup, Status, catalog::Restore, s3};
use anyhow::{Result, anyhow, ensure};
use axum::body::{Body, Bytes};
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::{ambient_authority, fs::Dir};
use futures_util::{StreamExt, stream::try_unfold};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use tokio_util::io::ReaderStream;
use tunnel_management::backup::{
    BackupDownload, BackupError, BackupFuture, BackupService, BackupSettingsUpdate, S3Settings,
};
use uuid::Uuid;

/// 校验远端存储设置，只在同一远端配置下沿用已保存的凭据
pub(super) fn s3_config(input: S3Settings, saved: Option<&s3::Config>) -> Result<s3::Config> {
    let secret = input
        .secret_access_key
        .filter(|value| !value.is_empty())
        .or_else(|| {
            saved
                .filter(|old| {
                    old.endpoint == input.endpoint
                        && old.region == input.region
                        && old.bucket == input.bucket
                        && old.access_key_id == input.access_key_id
                        && old.path_style == input.path_style
                })
                .map(|old| old.secret_access_key.clone())
        })
        .ok_or_else(|| anyhow!("请填写 S3 访问密钥"))?;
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

    fn save(&self, update: BackupSettingsUpdate) -> BackupFuture<'_, Value> {
        Box::pin(async move {
            let _guard = self.io.lock().await;
            let mut settings = self.state().settings.clone();
            settings
                .apply(update)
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
            let id = self.enqueue_create().map_err(|_| BackupError::Internal)?;
            Ok(json!({"id": id, "status": "running"}))
        })
    }

    fn restore(&self, id: Uuid) -> BackupFuture<'_, Value> {
        Box::pin(async move {
            check(self)?;
            // 管理接口已重新校验密码和会话，锁被占用时立即返回以避免延后受理。
            let _guard = self
                .io
                .try_lock()
                .map_err(|_| BackupError::Conflict("备份存储正在处理其他操作，请重新确认恢复"))?;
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
            let guard = self.io.lock().await;
            let record = self.find(id).ok_or(BackupError::NotFound)?;
            if record.status != Status::Completed {
                return Err(BackupError::Conflict("请选择已完成的备份"));
            }
            if record.size == 0 {
                return Err(BackupError::Unavailable("备份文件大小无效"));
            }
            let object = record.object();
            let checksum = record.sha256.ok_or(BackupError::Internal)?;
            let body = if let Some(config) = &record.s3 {
                // S3 删除若先完成，则由对象存储返回不存在，远程请求无需占用管理操作锁。
                drop(guard);
                s3::Store::new(config)
                    .map_err(|_| BackupError::Internal)?
                    .download(&object, record.size)
                    .await
                    .map_err(|_| BackupError::Unavailable("读取 S3 备份失败"))?
            } else {
                let file = open_local_backup(self.root.clone(), object, record.size).await?;
                drop(guard);
                Body::from_stream(ReaderStream::new(file))
            };
            Ok(BackupDownload {
                filename: record.filename,
                size: record.size,
                body: verified_body(body, record.size, checksum),
            })
        })
    }
}

async fn open_local_backup(
    root: PathBuf,
    object: String,
    size: u64,
) -> Result<tokio::fs::File, BackupError> {
    let file = tokio::task::spawn_blocking(move || -> Result<_> {
        let directory = Dir::open_ambient_dir(root, ambient_authority())?;
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        let file = directory.open_with(object, &options)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file() && metadata.len() == size,
            "备份文件类型或大小不匹配"
        );
        Ok(file.into_std())
    })
    .await
    .map_err(|_| BackupError::Internal)?
    .map_err(|_| BackupError::Unavailable("读取本地备份失败"))?;
    Ok(tokio::fs::File::from_std(file))
}

fn verified_body(body: Body, size: u64, expected: String) -> Body {
    Body::from_stream(try_unfold(
        (body.into_data_stream(), size, Sha256::new(), expected),
        |(mut stream, mut remaining, mut digest, expected)| async move {
            if remaining == 0 {
                return Ok(None);
            }
            while let Some(chunk) = stream.next().await {
                let chunk = chunk?;
                if chunk.is_empty() {
                    continue;
                }
                remaining = remaining
                    .checked_sub(chunk.len() as u64)
                    .ok_or_else(|| anyhow!("下载数据超过备份记录大小"))?;
                digest.update(&chunk);
                if remaining == 0 {
                    // 保留最后一个分块，直到 EOF 与摘要均确认，防止客户端接受损坏的完整文件。
                    while let Some(extra) = stream.next().await {
                        ensure!(extra?.is_empty(), "下载数据超过备份记录大小");
                    }
                    ensure!(
                        format!("{:x}", digest.clone().finalize()) == expected,
                        "下载备份摘要不匹配"
                    );
                }
                return Ok(Some((chunk, (stream, remaining, digest, expected))));
            }
            Err::<Option<(Bytes, _)>, _>(anyhow!("下载的备份不完整"))
        },
    ))
}

fn check(backup: &Backup) -> Result<(), BackupError> {
    backup
        .ensure_available()
        .map_err(|_| BackupError::Unavailable("完整备份与恢复需要单网关及独立的数据、日志目录"))
}

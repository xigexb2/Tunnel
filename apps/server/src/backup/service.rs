//! 管理端备份服务只返回公开状态与按记录授权的归档流。

use super::{
    Backup, Record, Status,
    catalog::{Catalog, Restore},
    s3,
};
use anyhow::{Result, anyhow, ensure};
use axum::body::{Body, Bytes};
use futures_util::{StreamExt, stream::try_unfold};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tunnel_management::backup::{
    BackupDownload, BackupError, BackupFuture, BackupService, BackupSettingsUpdate, S3Settings,
};
use tunnel_session::State;
use uuid::Uuid;

/// 校验远端存储设置，只在同一远端配置下沿用已保存的凭据
pub(super) fn s3_config(input: S3Settings, saved: Option<&s3::Config>) -> Result<s3::Config> {
    let path_style = s3::addressing::path_style(&input.endpoint, &input.bucket, input.path_style);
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
                        && s3::addressing::path_style(&old.endpoint, &old.bucket, old.path_style)
                            == path_style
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
        path_style,
    };
    s3::Store::new(&config)?;
    Ok(config)
}

/// 管理接口只在业务代次内持有数据库，索引读取已提交的记录。
pub(super) struct Service {
    backup: Arc<Backup>,
    state: Arc<State>,
}

impl Backup {
    pub(crate) fn service(self: &Arc<Self>, state: Arc<State>) -> Arc<dyn BackupService> {
        Arc::new(Service {
            backup: self.clone(),
            state,
        })
    }
}

impl BackupService for Service {
    fn snapshot(&self) -> BackupFuture<'_, Value> {
        Box::pin(async { Ok(load(&self.state).await?.snapshot()) })
    }

    fn save(&self, update: BackupSettingsUpdate) -> BackupFuture<'_, Value> {
        Box::pin(async move {
            let _guard = self.backup.io.lock().await;
            let mut settings = load(&self.state).await?.settings;
            settings
                .apply(update)
                .map_err(|_| BackupError::Invalid("备份存储配置无效，请检查 S3 参数和访问密钥"))?;
            self.backup
                .update(&self.state.db, |catalog| {
                    if super::schedule::configured(&catalog.settings)
                        != super::schedule::configured(&settings)
                        || catalog.settings.can_archive() != settings.can_archive()
                    {
                        catalog.schedule_changed_at = Some(chrono::Utc::now());
                    }
                    catalog.settings = settings;
                    Ok(catalog.settings.public())
                })
                .await
                .map_err(|_| BackupError::Internal)
        })
    }

    fn test(&self, input: S3Settings) -> BackupFuture<'_, Value> {
        Box::pin(async move {
            let current = load(&self.state).await?;
            let config = s3_config(input, current.settings.s3.as_ref())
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
            let _guard = self.backup.io.lock().await;
            let current = load(&self.state).await?;
            if current.busy() {
                return Err(BackupError::Conflict("已有备份或恢复任务正在运行"));
            }
            if !current.settings.can_archive() {
                return Err(BackupError::Invalid("请先配置 S3 对象存储"));
            }
            let id = self
                .backup
                .enqueue_create(&self.state.db, None)
                .await
                .map_err(|_| BackupError::Internal)?;
            Ok(json!({"id": id, "status": "running"}))
        })
    }

    fn restore(&self, id: Uuid) -> BackupFuture<'_, Value> {
        Box::pin(async move {
            // 管理接口已重新校验密码和会话，锁被占用时立即返回以避免延后受理。
            let _guard =
                self.backup.io.try_lock().map_err(|_| {
                    BackupError::Conflict("备份存储正在处理其他操作，请重新确认恢复")
                })?;
            let current = load(&self.state).await?;
            if current.busy() {
                return Err(BackupError::Conflict("已有备份或恢复任务正在运行"));
            }
            let record = current
                .records
                .into_iter()
                .find(|item| item.id == id)
                .ok_or(BackupError::NotFound)?;
            require_object_storage(&record)?;
            if record.status != Status::Completed {
                return Err(BackupError::Conflict("请选择已完成的备份"));
            }
            self.backup
                .update(&self.state.db, |catalog| {
                    ensure!(!catalog.busy(), "已有备份或恢复任务正在运行");
                    catalog.restore = Some(Restore {
                        id,
                        status: Status::Running,
                        error: None,
                    });
                    Ok(())
                })
                .await
                .map_err(|_| BackupError::Conflict("已有备份或恢复任务正在运行"))?;
            self.backup.changed.notify_one();
            Ok(json!({"id": id, "status": "running"}))
        })
    }

    fn remove(&self, id: Uuid) -> BackupFuture<'_, Value> {
        Box::pin(async move {
            let _guard = self.backup.io.lock().await;
            let current = load(&self.state).await?;
            if current.busy() {
                return Err(BackupError::Conflict("任务运行时无法删除备份"));
            }
            let record = current
                .records
                .into_iter()
                .find(|item| item.id == id)
                .ok_or(BackupError::NotFound)?;
            require_object_storage(&record)?;
            self.backup
                .remove_artifact(&record)
                .await
                .map_err(|_| BackupError::Unavailable("删除备份失败"))?;
            self.backup
                .update(&self.state.db, |catalog| {
                    catalog.records.retain(|item| item.id != id);
                    Ok(())
                })
                .await
                .map_err(|_| BackupError::Internal)?;
            Ok(json!({"ok": true}))
        })
    }

    fn download(&self, id: Uuid) -> BackupFuture<'_, BackupDownload> {
        Box::pin(async move {
            let guard = self.backup.io.lock().await;
            let current = load(&self.state).await?;
            let record = current
                .records
                .into_iter()
                .find(|item| item.id == id)
                .ok_or(BackupError::NotFound)?;
            if record.status != Status::Completed {
                return Err(BackupError::Conflict("请选择已完成的备份"));
            }
            if record.size == 0 {
                return Err(BackupError::Unavailable("备份文件大小无效"));
            }
            let object = record.object();
            let store = s3::Store::new(require_object_storage(&record)?)
                .map_err(|_| BackupError::Internal)?;
            let checksum = record.sha256.ok_or(BackupError::Internal)?;
            // 如果删除先完成，对象存储会直接返回不存在。
            drop(guard);
            let body = store
                .download(&object, record.size)
                .await
                .map_err(|_| BackupError::Unavailable("读取 S3 备份失败"))?;
            Ok(BackupDownload {
                filename: record.filename,
                size: record.size,
                body: verified_body(body, record.size, checksum),
            })
        })
    }
}

async fn load(state: &State) -> Result<Catalog, BackupError> {
    Catalog::load(&state.db)
        .await
        .map_err(|_| BackupError::Internal)
}

fn require_object_storage(record: &Record) -> Result<&s3::Config, BackupError> {
    record
        .object_storage()
        .ok_or(BackupError::Conflict("历史本地备份记录仅可查看"))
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
                        data_encoding::HEXLOWER.encode(&digest.clone().finalize()) == expected,
                        "下载备份摘要不匹配"
                    );
                }
                return Ok(Some((chunk, (stream, remaining, digest, expected))));
            }
            Err::<Option<(Bytes, _)>, _>(anyhow!("下载的备份不完整"))
        },
    ))
}

//! 托管候选写入数据库后，才提交代次选择与轮换进度

use super::{MaterialRotation, REWRAP_BATCH};
use anyhow::{Context, Result};
use std::{future::Future, path::Path, pin::Pin, sync::Arc};
use tunnel_pki::TrustMaterial;
use tunnel_storage::{
    Database,
    material_rotation::{Operation, Progress},
    notifications::{NotificationCipher, RewrapValidation},
};

#[derive(Clone, Copy)]
pub enum ManagedReplacement<'a> {
    Trust {
        material: &'a TrustMaterial,
        generation: &'a str,
    },
    Keyring {
        path: &'a Path,
        digest: &'a str,
    },
    GeneratedKeyring {
        generation: &'a str,
    },
    TransportToken {
        retire: bool,
    },
}

/// 启动时选定的材料代次，负责保存与复读数据库中的候选材料
pub trait ManagedMaterialPublisher: Send + Sync {
    fn installation_id(&self) -> &str;
    fn database_nonce(&self) -> &str;
    fn active_digest(&self) -> &str;
    /// 查找轮换操作先前暂存的材料摘要，尚未完成暂存时返回 `None`
    fn resume<'a>(
        &'a self,
        db: &'a Database,
        operation: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<String>>> + Send + 'a>>;
    /// 写入并校验候选材料，返回用于数据库选择提交的摘要
    fn stage<'a>(
        &'a self,
        db: &'a Database,
        operation: &'a str,
        replacement: ManagedReplacement<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<String>> + Send + 'a>>;
}

pub(super) async fn recover_candidate(
    db: &Database,
    operation: &Operation,
    publisher: &Arc<dyn ManagedMaterialPublisher>,
) -> Result<bool> {
    let Some(digest) = publisher.resume(db, &operation.id).await? else {
        return Ok(false);
    };
    publish_candidate(db, operation, publisher.as_ref(), &digest, false).await?;
    Ok(true)
}

/// 根据运行进程已加载的摘要提交完成状态，仍等待加载时返回目标摘要
pub(super) async fn record_loaded(
    db: &Database,
    operation: &Operation,
    publisher: &dyn ManagedMaterialPublisher,
    code: &'static str,
) -> Result<Option<String>> {
    let target = operation.target_generation.as_deref();
    let progress = if target == Some(publisher.active_digest()) {
        Progress::state("succeeded", Some(code))
    } else {
        let selected = db.bootstrap_binding().await?;
        if selected
            .as_ref()
            .and_then(|binding| binding.material_digest.as_deref())
            == target
            && target.is_some()
        {
            return Ok(operation.target_generation.clone());
        }
        // 只有进程确实加载过目标代次才确认生效，后续记录不能替代运行回执。
        Progress::state("needs_attention", Some("managed_generation_superseded"))
    };
    db.record_material_progress(operation, progress).await?;
    Ok(None)
}

pub(super) async fn publish_candidate(
    db: &Database,
    operation: &Operation,
    publisher: &dyn ManagedMaterialPublisher,
    digest: &str,
    reopen: bool,
) -> Result<()> {
    if !db
        .publish_managed_rotation(
            operation,
            publisher.installation_id(),
            publisher.database_nonce(),
            publisher.active_digest(),
            digest,
            reopen,
        )
        .await?
    {
        db.record_material_progress(
            operation,
            Progress::state("failed", Some("managed_generation_changed")),
        )
        .await?;
    }
    Ok(())
}

impl MaterialRotation {
    pub(super) async fn advance_managed_keyring(
        &self,
        db: &Database,
        operation: &Operation,
    ) -> Result<()> {
        let Some(publisher) = &self.managed else {
            db.record_material_progress(
                operation,
                Progress::state("failed", Some("managed_material_unavailable")),
            )
            .await?;
            return Ok(());
        };
        if operation.status == "waiting_external" {
            return record_loaded(
                db,
                operation,
                publisher.as_ref(),
                "runtime_keyring_verified",
            )
            .await
            .map(drop);
        }
        if recover_candidate(db, operation, publisher).await? {
            return Ok(());
        }
        let Some((current, _)) = self
            .versioned_cipher()
            .filter(|(cipher, _)| cipher.active_id() == operation.expected_generation)
        else {
            db.record_material_progress(
                operation,
                Progress::state("failed", Some("key_generation_changed")),
            )
            .await?;
            return Ok(());
        };
        if operation.action == "generate" {
            return self
                .generate_managed_keyring(db, operation, publisher)
                .await;
        }
        let Some(path) = self.successor_keyring.as_ref().cloned() else {
            db.record_material_progress(
                operation,
                Progress::state("failed", Some("keyring_candidate_invalid")),
            )
            .await?;
            return Ok(());
        };
        let prepared = tokio::task::spawn_blocking(move || {
            NotificationCipher::from_keyring_snapshot(&path).map(|snapshot| (path, snapshot))
        })
        .await?;
        let Ok((path, (candidate, candidate_digest))) = prepared else {
            db.record_material_progress(
                operation,
                Progress::state("failed", Some("keyring_candidate_invalid")),
            )
            .await?;
            return Ok(());
        };
        let retire = match current.check_successor(&candidate) {
            Ok(retire) => retire,
            Err(_) => {
                db.record_material_progress(
                    operation,
                    Progress::state("failed", Some("keyring_candidate_invalid")),
                )
                .await?;
                return Ok(());
            }
        };
        if retire && !verify_retirement(db, operation, &candidate, &candidate_digest).await? {
            return Ok(());
        }
        let result = publisher
            .stage(
                db,
                &operation.id,
                ManagedReplacement::Keyring {
                    path: &path,
                    digest: &candidate_digest,
                },
            )
            .await;
        let Ok(digest) = result else {
            db.record_material_progress(
                operation,
                Progress::state("failed", Some("managed_stage_failed")),
            )
            .await?;
            return Ok(());
        };
        publish_candidate(db, operation, publisher.as_ref(), &digest, false).await
    }

    async fn generate_managed_keyring(
        &self,
        db: &Database,
        operation: &Operation,
        publisher: &Arc<dyn ManagedMaterialPublisher>,
    ) -> Result<()> {
        let id = uuid::Uuid::parse_str(&operation.id)?;
        let generation = id.simple().to_string();
        let result = publisher
            .stage(
                db,
                &operation.id,
                ManagedReplacement::GeneratedKeyring {
                    generation: &generation,
                },
            )
            .await;
        let Ok(digest) = result else {
            db.record_material_progress(
                operation,
                Progress::state("failed", Some("managed_keyring_generation_failed")),
            )
            .await?;
            return Ok(());
        };
        publish_candidate(db, operation, publisher.as_ref(), &digest, false).await
    }
}

async fn verify_retirement(
    db: &Database,
    operation: &Operation,
    cipher: &NotificationCipher,
    candidate_digest: &str,
) -> Result<bool> {
    let cursor = if operation.target_generation.as_deref() == Some(candidate_digest) {
        operation.cursor_id.as_deref()
    } else {
        None
    };
    let result = db
        .rewrap_notification_keys(cipher, cursor, REWRAP_BATCH, true)
        .await;
    let batch = match result {
        Ok(batch) => batch,
        Err(error) if error.is::<RewrapValidation>() => {
            db.record_material_progress(
                operation,
                Progress::state("failed", Some("channel_ciphertext_validation_failed")),
            )
            .await?;
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    let Some(next) = batch.next_after_id.as_deref() else {
        return Ok(true);
    };
    db.record_material_progress(
        operation,
        Progress {
            status: "verifying",
            target: Some(candidate_digest),
            cursor: Some(next),
            scanned: batch.scanned.try_into().context("包装密钥扫描数量溢出")?,
            changed: 0,
            code: None,
        },
    )
    .await?;
    Ok(false)
}

//! CA 轮换以数据库暂存候选，运行期只以实际加载的签发链确认为准

use super::{
    TRUST,
    managed::{self, ManagedMaterialPublisher, ManagedReplacement},
};
use anyhow::{Context, Result};
use std::sync::Arc;
use tunnel_pki::{
    RootCaFiles, TrustMaterial, TrustStage, TrustStageResult, prepare_trust_material,
};
use tunnel_storage::{
    Database,
    material_rotation::{MANAGED_CA_RELOAD_REQUIRED, Operation, Progress},
};

mod schedule;
mod stage;
mod successor;
use stage::Stage;
use successor::Successor;

pub(super) struct TrustRotation {
    current: Arc<TrustMaterial>,
    pub(super) successor: Option<Successor>,
    pub(super) signer_rejected: bool,
    pub(super) same_root_successor: bool,
    host: String,
    pub(super) active: Arc<TrustStageResult>,
    pub(super) generation: String,
    pub(super) schedule: Option<schedule::Schedule>,
    pub(super) automatic_schedule_error: Option<&'static str>,
}

impl TrustRotation {
    pub(super) fn load(
        current: Arc<TrustMaterial>,
        host: String,
        rotation_root: Option<RootCaFiles>,
        managed: bool,
    ) -> Result<Self> {
        let active = Arc::new(current.describe()?);
        let generation = active.generation();
        let mut successor = Successor::load(rotation_root, managed);
        let signer_rejected = if let Some(Successor::AuthorizedSigner(root)) = &successor
            && let Err(error) = root.check_signing_root(&active.signing_root)
        {
            tracing::warn!(%error, "授权签名来源未通过根证书校验");
            successor = None;
            true
        } else {
            false
        };
        let (schedule, automatic_schedule_error) =
            match schedule::Schedule::load(&current, &active, successor.as_ref()) {
                Ok(schedule) => (schedule, None),
                Err(error) => {
                    tracing::warn!(%error, "自动 CA 轮换候选未通过预检，继续使用已登记的签发材料");
                    (None, Some("automatic_pki_preflight_failed"))
                }
            };
        let same_root_successor = successor
            .as_ref()
            .is_some_and(|source| source.shares_signing_root(&active));
        Ok(Self {
            current,
            successor,
            signer_rejected,
            same_root_successor,
            host,
            active,
            generation,
            schedule,
            automatic_schedule_error,
        })
    }

    pub(super) async fn advance(
        &self,
        db: &Database,
        managed: Option<&Arc<dyn ManagedMaterialPublisher>>,
    ) -> Result<Option<String>> {
        let Some(operation) = db.current_material_rotation(TRUST).await? else {
            if let Some(schedule) = &self.schedule {
                schedule.queue_due(db, &self.generation).await?;
            }
            return Ok(None);
        };
        if operation.status == "waiting_external" {
            Stage::discard(db, &operation.id).await?;
            if let Some(publisher) = managed {
                let pending = managed::record_loaded(
                    db,
                    &operation,
                    publisher.as_ref(),
                    "runtime_trust_verified",
                )
                .await?;
                return Ok(pending.filter(|_| {
                    operation.result_code.as_deref() == Some(MANAGED_CA_RELOAD_REQUIRED)
                }));
            }
            if operation.target_generation.as_deref() == Some(self.generation.as_str()) {
                let mut progress = Progress::state("succeeded", Some("runtime_trust_verified"));
                progress.target = Some(&self.generation);
                db.record_material_progress(&operation, progress).await?;
            } else if operation.expected_generation != self.generation {
                db.record_material_progress(
                    &operation,
                    Progress::state("failed", Some("trust_generation_changed")),
                )
                .await?;
            }
            return Ok(None);
        }
        if operation.expected_generation != self.generation {
            Stage::discard(db, &operation.id).await?;
            db.record_material_progress(
                &operation,
                Progress::state("failed", Some("trust_generation_changed")),
            )
            .await?;
            return Ok(None);
        }
        let stage = match operation.action.as_str() {
            "trust" => TrustStage::Trust,
            "activate" => TrustStage::Activate,
            "retire" => TrustStage::Retire,
            _ => anyhow::bail!("无效的信任轮换阶段"),
        };
        let operation_id = uuid::Uuid::parse_str(&operation.id)?;
        if matches!(stage, TrustStage::Retire) && operation.status == "verifying" {
            return self
                .verify_remaining_devices(db, &operation, managed)
                .await
                .map(|()| None);
        }
        let automatic = operation.source == "automatic";
        // 数据库已将任务从排队推进到准备中，取消请求不能再删除该候选的归属。
        let staged = match Stage::read(db, &operation.id).await? {
            Some(staged) => staged,
            None => match self
                .prepare_stage(stage, automatic, managed.is_some())
                .await?
            {
                Ok(staged) => staged.reserve(db, &operation.id).await?,
                Err(error) => {
                    tracing::warn!(%operation_id, %error, "信任材料预检未通过");
                    db.record_material_progress(
                        &operation,
                        Progress::state("failed", Some("pki_preparation_failed")),
                    )
                    .await?;
                    return Ok(None);
                }
            },
        };
        let summary = &staged.summary;
        let generation = summary.generation();
        if automatic
            && !self
                .schedule
                .as_ref()
                .is_some_and(|schedule| schedule.approves(summary, &self.active))
        {
            db.record_material_progress(
                &operation,
                Progress::state("failed", Some("automatic_successor_changed")),
            )
            .await?;
            Stage::discard(db, &operation.id).await?;
            return Ok(None);
        }
        if !matches!(stage, TrustStage::Retire)
            && generation != self.generation
            && let Some(publisher) = managed
        {
            let reopen = matches!(stage, TrustStage::Activate)
                && summary.signing_root == self.active.signing_root
                && summary.trusted_roots == self.active.trusted_roots;
            Self::publish_trust(db, &operation, publisher, &staged, reopen).await?;
            return Ok(None);
        }
        let mut progress = if matches!(stage, TrustStage::Retire) {
            Progress::state("verifying", None)
        } else if generation == self.generation {
            Progress::state("succeeded", Some("root_already_trusted"))
        } else {
            Progress::state("waiting_external", Some("pki_deployment_required"))
        };
        progress.target = Some(&generation);
        if db.record_material_progress(&operation, progress).await?
            && !matches!(stage, TrustStage::Retire)
        {
            Stage::discard(db, &operation.id).await?;
        }
        Ok(None)
    }

    async fn prepare_stage(
        &self,
        stage: TrustStage,
        automatic: bool,
        managed: bool,
    ) -> Result<Result<Stage>> {
        let current = self.current.clone();
        let successor = self.successor.clone();
        let active = self.active.clone();
        let host = self.host.clone();
        Ok(tokio::task::spawn_blocking(move || {
            let material = if matches!(stage, TrustStage::Retire) {
                prepare_trust_material(&current, None, &host, stage)?
            } else {
                successor
                    .context("本阶段须配置后继中间 CA 来源")?
                    .prepare(&current, &host, stage, &active, automatic)?
            };
            Stage::new(&material, managed)
        })
        .await?)
    }

    async fn verify_remaining_devices(
        &self,
        db: &Database,
        operation: &Operation,
        managed: Option<&Arc<dyn ManagedMaterialPublisher>>,
    ) -> Result<()> {
        let devices = db
            .active_certificate_chains(operation.cursor_id.as_deref().unwrap_or_default())
            .await?;
        let staged = Stage::read(db, &operation.id).await?.filter(|staged| {
            staged.summary.trusted_roots.len() == 1
                && operation.target_generation.as_deref()
                    == Some(staged.summary.generation().as_str())
        });
        let Some(staged) = staged else {
            db.record_material_progress(
                operation,
                Progress::state("failed", Some("pki_preparation_failed")),
            )
            .await?;
            Stage::discard(db, &operation.id).await?;
            return Ok(());
        };
        let root = staged.root.clone();
        let proof = tokio::task::spawn_blocking(move || {
            if devices
                .iter()
                .any(|(_, chain)| tunnel_pki::verify_registered_device(&root, chain).is_err())
            {
                return None;
            }
            let cursor = devices
                .last()
                .filter(|_| devices.len() == 64)
                .map(|(id, _)| id.clone());
            Some((devices.len() as i64, cursor))
        })
        .await?;
        let progress = match proof {
            Some((scanned, cursor)) => {
                if cursor.is_none()
                    && let Some(publisher) = managed
                {
                    return Self::publish_trust(db, operation, publisher, &staged, false).await;
                }
                let status = if cursor.is_some() {
                    "verifying"
                } else {
                    "waiting_external"
                };
                let code = cursor.is_none().then_some("pki_deployment_required");
                db.record_material_progress(
                    operation,
                    Progress {
                        status,
                        target: None,
                        cursor: cursor.as_deref(),
                        scanned,
                        changed: 0,
                        code,
                    },
                )
                .await?;
                return Ok(());
            }
            None => Progress::state("failed", Some("active_devices_require_old_root")),
        };
        db.record_material_progress(operation, progress).await?;
        Stage::discard(db, &operation.id).await?;
        Ok(())
    }

    async fn publish_trust(
        db: &Database,
        operation: &Operation,
        publisher: &Arc<dyn ManagedMaterialPublisher>,
        staged: &Stage,
        reopen: bool,
    ) -> Result<()> {
        let generation = staged.summary.generation();
        let material = staged.material()?;
        let result = publisher
            .stage(
                db,
                &operation.id,
                ManagedReplacement::Trust {
                    material: &material,
                    generation: &generation,
                },
            )
            .await;
        let Ok(digest) = result else {
            db.record_material_progress(
                operation,
                Progress::state("failed", Some("managed_stage_failed")),
            )
            .await?;
            Stage::discard(db, &operation.id).await?;
            return Ok(());
        };
        managed::publish_candidate(db, operation, publisher.as_ref(), &digest, reopen).await?;
        Stage::discard(db, &operation.id).await
    }
}

//! CA 阶段生成完整目录，运行期只以实际加载的签发链确认为准

use super::{
    TRUST,
    managed::{self, ManagedMaterialPublisher, ManagedReplacement},
};
use anyhow::{Context, Result};
use std::{fs, path::PathBuf, sync::Arc};
use tunnel_pki::{RootCaFiles, TrustStage, TrustStageResult};
use tunnel_storage::{
    Database,
    material_rotation::{MANAGED_CA_RELOAD_REQUIRED, Operation, Progress},
};

mod schedule;
mod successor;
use successor::Successor;

pub(super) struct TrustRotation {
    current: PathBuf,
    pub(super) successor: Option<Successor>,
    pub(super) signer_rejected: bool,
    pub(super) same_root_successor: bool,
    stages: PathBuf,
    host: String,
    pub(super) active: Arc<TrustStageResult>,
    pub(super) generation: String,
    pub(super) schedule: Option<schedule::Schedule>,
    pub(super) automatic_schedule_error: Option<&'static str>,
}

impl TrustRotation {
    pub(super) fn load(
        current: PathBuf,
        stages: PathBuf,
        host: String,
        issuer: &str,
        roots: &str,
        rotation_root: Option<RootCaFiles>,
    ) -> Result<Self> {
        let active = Arc::new(tunnel_pki::describe_trust(&current)?);
        let runtime_roots = tunnel_pki::certificates(roots)?
            .iter()
            .map(|root| tunnel_pki::fingerprint(root.as_ref()))
            .collect::<Vec<_>>();
        anyhow::ensure!(
            active.issuer == issuer && active.trusted_roots == runtime_roots,
            "签发材料在加载期间发生变化"
        );
        let generation = active.generation();
        let mut successor = Successor::load(rotation_root);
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
            stages,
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
        let output = self.stages.join(operation_id.to_string());
        if matches!(stage, TrustStage::Retire) && operation.status == "verifying" {
            return self
                .verify_remaining_devices(db, &operation, output, managed)
                .await
                .map(|()| None);
        }
        let current = self.current.clone();
        let successor = self.successor.clone();
        let active = self.active.clone();
        let host = self.host.clone();
        let expected = self.generation.clone();
        let automatic = operation.source == "automatic";
        let staged_path = output.clone();
        let prepared = tokio::task::spawn_blocking(move || -> Result<_> {
            anyhow::ensure!(
                tunnel_pki::describe_trust(&current)?.generation() == expected,
                "运行目录中的 CA 材料发生变化"
            );
            fs::create_dir_all(output.parent().context("无效的信任材料目录")?)?;
            if output.is_dir() {
                // 操作标识固定，重新执行时验证前一次已发布的完整目录
                if let Some(source) = &successor
                    && matches!(stage, TrustStage::Activate)
                {
                    source.verify_stage(&current, &output, &active, automatic)
                } else {
                    tunnel_pki::describe_trust(&output)
                }
            } else if matches!(stage, TrustStage::Retire) {
                tunnel_pki::prepare_trust_stage(&current, None, &output, &host, stage)
            } else {
                successor
                    .context("本阶段须配置后继中间 CA 来源")?
                    .prepare(&current, &output, &host, stage, &active, automatic)
            }
        })
        .await?;
        let summary = match prepared {
            Ok(summary) => summary,
            Err(error) => {
                tracing::warn!(%operation_id, %error, "信任材料预检未通过");
                db.record_material_progress(
                    &operation,
                    Progress::state("failed", Some("pki_preparation_failed")),
                )
                .await?;
                return Ok(None);
            }
        };
        let generation = summary.generation();
        if automatic
            && !self
                .schedule
                .as_ref()
                .is_some_and(|schedule| schedule.approves(&summary, &self.active))
        {
            db.record_material_progress(
                &operation,
                Progress::state("failed", Some("automatic_successor_changed")),
            )
            .await?;
            return Ok(None);
        }
        if !matches!(stage, TrustStage::Retire)
            && generation != self.generation
            && let Some(publisher) = managed
        {
            let reopen = matches!(stage, TrustStage::Activate)
                && summary.signing_root == self.active.signing_root
                && summary.trusted_roots == self.active.trusted_roots;
            Self::publish_trust(db, &operation, publisher, staged_path, generation, reopen).await?;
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
        db.record_material_progress(&operation, progress).await?;
        Ok(None)
    }

    async fn verify_remaining_devices(
        &self,
        db: &Database,
        operation: &Operation,
        path: PathBuf,
        managed: Option<&Arc<dyn ManagedMaterialPublisher>>,
    ) -> Result<()> {
        let devices = db
            .active_certificate_chains(operation.cursor_id.as_deref().unwrap_or_default())
            .await?;
        let expected = operation.target_generation.clone();
        let staged_path = path.clone();
        let proof =
            tokio::task::spawn_blocking(move || -> Result<Option<(i64, Option<String>)>> {
                let staged = tunnel_pki::describe_trust(&path)?;
                anyhow::ensure!(
                    staged.trusted_roots.len() == 1
                        && expected.as_deref() == Some(staged.generation().as_str()),
                    "撤旧目录与已预检的签发代次不一致"
                );
                let root = fs::read_to_string(path.join("root.pem"))?;
                for (_, chain) in &devices {
                    if tunnel_pki::verify_registered_device(&root, chain).is_err() {
                        return Ok(None);
                    }
                }
                let cursor = (devices.len() == 64).then(|| devices.last().unwrap().0.clone());
                Ok(Some((devices.len() as i64, cursor)))
            })
            .await?;
        let progress = match proof {
            Ok(Some((scanned, cursor))) => {
                if cursor.is_none()
                    && let Some(publisher) = managed
                {
                    let generation = operation
                        .target_generation
                        .clone()
                        .context("撤旧材料缺少预检代次")?;
                    return Self::publish_trust(
                        db,
                        operation,
                        publisher,
                        staged_path,
                        generation,
                        false,
                    )
                    .await;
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
            Ok(None) => Progress::state("failed", Some("active_devices_require_old_root")),
            Err(_) => Progress::state("failed", Some("pki_preparation_failed")),
        };
        db.record_material_progress(operation, progress).await?;
        Ok(())
    }

    async fn publish_trust(
        db: &Database,
        operation: &Operation,
        publisher: &Arc<dyn ManagedMaterialPublisher>,
        path: PathBuf,
        generation: String,
        reopen: bool,
    ) -> Result<()> {
        let staged = Arc::clone(publisher);
        let id = operation.id.clone();
        let result = tokio::task::spawn_blocking(move || {
            staged.stage(
                &id,
                ManagedReplacement::Trust {
                    path: &path,
                    generation: &generation,
                },
            )
        })
        .await?;
        let Ok(digest) = result else {
            db.record_material_progress(
                operation,
                Progress::state("failed", Some("managed_stage_failed")),
            )
            .await?;
            return Ok(());
        };
        managed::publish_candidate(db, operation, publisher.as_ref(), &digest, reopen).await
    }
}

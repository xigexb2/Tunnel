//! CA 阶段生成完整目录，运行期只以实际加载的签发链确认为准

use super::{
    TRUST,
    managed::{self, ManagedMaterialPublisher, ManagedReplacement},
};
use anyhow::{Context, Result};
use std::{env, fs, path::PathBuf, sync::Arc};
use tunnel_pki::{TrustStage, TrustStageResult};
use tunnel_storage::{
    Database,
    material_rotation::{Operation, Progress},
};

mod schedule;

pub(super) struct TrustRotation {
    current: PathBuf,
    pub(super) successor: Option<PathBuf>,
    stages: PathBuf,
    host: String,
    pub(super) active: TrustStageResult,
    pub(super) generation: String,
    pub(super) schedule: Option<schedule::Schedule>,
}

impl TrustRotation {
    pub(super) fn load(
        current: PathBuf,
        data: PathBuf,
        host: String,
        issuer: &str,
        roots: &str,
    ) -> Result<Self> {
        let active = tunnel_pki::describe_trust(&current)?;
        let runtime_roots = tunnel_pki::certificates(roots)?
            .iter()
            .map(|root| tunnel_pki::fingerprint(root.as_ref()))
            .collect::<Vec<_>>();
        anyhow::ensure!(
            active.issuer == issuer && active.trusted_roots == runtime_roots,
            "签发材料在加载期间发生变化"
        );
        let generation = active.generation();
        let successor = env::var_os("XIGEXB_PKI_SUCCESSOR_DIR").map(PathBuf::from);
        let schedule = match schedule::Schedule::load(&current, &active, successor.as_deref()) {
            Ok(schedule) => schedule,
            Err(error) => {
                tracing::warn!(%error, "自动 CA 轮换候选未通过预检，继续使用已登记的签发材料");
                None
            }
        };
        Ok(Self {
            current,
            successor,
            stages: data.join("rotation-stages/pki"),
            host,
            active,
            generation,
            schedule,
        })
    }

    pub(super) async fn advance(
        &self,
        db: &Database,
        managed: Option<&Arc<dyn ManagedMaterialPublisher>>,
    ) -> Result<()> {
        let Some(operation) = db.current_material_rotation(TRUST).await? else {
            if let Some(schedule) = &self.schedule {
                schedule.queue_due(db, &self.generation).await?;
            }
            return Ok(());
        };
        if operation.status == "waiting_external" {
            if let Some(publisher) = managed {
                return managed::record_loaded(
                    db,
                    &operation,
                    publisher.as_ref(),
                    "runtime_trust_verified",
                )
                .await;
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
            return Ok(());
        }
        if let Some(publisher) = managed
            && managed::recover_candidate(db, &operation, publisher).await?
        {
            return Ok(());
        }
        if operation.expected_generation != self.generation {
            db.record_material_progress(
                &operation,
                Progress::state("failed", Some("trust_generation_changed")),
            )
            .await?;
            return Ok(());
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
                .await;
        }
        let current = self.current.clone();
        let successor = self.successor.clone();
        let host = self.host.clone();
        let expected = self.generation.clone();
        let staged_path = output.clone();
        let prepared = tokio::task::spawn_blocking(move || -> Result<_> {
            anyhow::ensure!(
                tunnel_pki::describe_trust(&current)?.generation() == expected,
                "运行目录中的 CA 材料发生变化"
            );
            fs::create_dir_all(output.parent().context("无效的信任材料目录")?)?;
            if output.is_dir() {
                // 操作标识固定，重新执行时验证前一次已发布的完整目录
                tunnel_pki::describe_trust(&output)
            } else {
                let successor = (!matches!(stage, TrustStage::Retire))
                    .then_some(successor.as_deref())
                    .flatten();
                tunnel_pki::prepare_trust_stage(&current, successor, &output, &host, stage)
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
                return Ok(());
            }
        };
        let generation = summary.generation();
        if operation.source == "automatic"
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
            return Ok(());
        }
        if !matches!(stage, TrustStage::Retire)
            && generation != self.generation
            && let Some(publisher) = managed
        {
            return Self::publish_trust(db, &operation, publisher, staged_path, generation).await;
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
        Ok(())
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
                    return Self::publish_trust(db, operation, publisher, staged_path, generation)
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
        managed::publish_candidate(db, operation, publisher.as_ref(), &digest).await
    }
}

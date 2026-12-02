//! 向当前提供端控制代次同步持久快照，并核验实际应用结果。

use anyhow::{Context, Result, ensure};
use std::{sync::Arc, time::Duration};
use tokio::{sync::Notify, task::JoinHandle};
use tunnel_protocol::snapshot::Command;
use tunnel_session::{Control, SnapshotError, State};
use tunnel_storage::{Mapping, MappingAssignment, configuration_history::Phase};
use uuid::Uuid;

pub(super) struct Task(JoinHandle<()>);

impl Task {
    pub(super) fn start(
        state: Arc<State>,
        owner: String,
        device: String,
        generation: Uuid,
        updates: Arc<Notify>,
    ) -> Self {
        Self(tokio::spawn(async move {
            let session = generation.to_string();
            let mut after = String::new();
            loop {
                if !state.verify_snapshot_generation(&device, generation).await {
                    return;
                }
                let page = state
                    .db
                    .due_mapping_assignments(&owner, &device, &session, &after)
                    .await;
                let assignments = match page {
                    Ok(items) => items,
                    Err(error) => {
                        tracing::warn!(%device, %error, "读取待下发映射配置失败");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                };
                if assignments.is_empty() {
                    let had_page = !after.is_empty();
                    after.clear();
                    let retry = if had_page { 3 } else { 30 };
                    let _ =
                        tokio::time::timeout(Duration::from_secs(retry), updates.notified()).await;
                }
                for assignment in assignments {
                    after.clone_from(&assignment.path);
                    if let Err(error) = deliver(&state, generation, &session, assignment).await {
                        tracing::warn!(%device, %error, "保存映射执行回执失败");
                    }
                }
            }
        }))
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn deliver(
    state: &State,
    generation: Uuid,
    session: &str,
    item: MappingAssignment,
) -> Result<()> {
    {
        let _guard = state.mapping_gate.read().await;
        if !state.db.is_mapping_assignment_current(&item).await? {
            return Ok(());
        }
    }
    let response = state
        .exchange_snapshot(
            &item.device,
            Some(generation),
            Command::Install {
                version: item.version,
                path: item.path.clone(),
                target: item.target.clone(),
            },
        )
        .await;
    let (phase, result) = match response {
        Ok(_) => (Phase::Applied, "snapshot_installed"),
        Err(SnapshotError::Rejected(_)) => (Phase::Failed, "snapshot_rejected"),
        Err(_) => return Ok(()),
    };
    let _guard = state.mapping_gate.read().await;
    let mut controls = state.controls.lock().await;
    let Some(confirmed) = controls
        .get_mut(&item.device)
        .filter(|current| current.generation == generation)
    else {
        return Ok(());
    };
    if state
        .db
        .mapping_assignment_receipt(&item, phase, session, result)
        .await?
        && phase == Phase::Applied
        && let Some(installed) = confirmed.mapping_assignments.as_mut()
    {
        if item.target.is_some() {
            installed.insert(item.path, item.version.revision);
        } else {
            installed.remove(&item.path);
        }
    }
    Ok(())
}

/// 控制连接成功写入配置帧后，记录仍匹配当前操作和会话的下发事实。
pub(super) async fn record_dispatch(
    state: &State,
    (owner, device, generation): (&str, &str, Uuid),
    command: &Command,
) -> Result<()> {
    if matches!(command, Command::Commit { .. }) {
        return Ok(());
    }
    let _guard = state.mapping_gate.read().await;
    let controls = state.controls.lock().await;
    if !controls
        .get(device)
        .is_some_and(|entry| current(entry, generation))
    {
        return Ok(());
    }
    let session = generation.to_string();
    match command {
        Command::Install { path, version, .. } => {
            state
                .db
                .mapping_assignment_dispatched(owner, device, path, *version, &session)
                .await?;
        }
        Command::Prepare { version, .. } => {
            if let Some(change) = state
                .db
                .mapping_change_by_id(owner, version.operation_id)
                .await?
                .filter(|change| {
                    change.phase.active()
                        && change.version == *version
                        && change.desired.provider == device
                })
            {
                state
                    .db
                    .mapping_attempt_receipt(&change, Phase::Dispatched, &session, "prepare")
                    .await?;
            }
        }
        Command::Commit { .. } => {}
    }
    Ok(())
}

/// 新工作在同一控制代次读取映射确认，避免重连初期使用未经确认的配置。
pub(crate) async fn ready(state: &State, mapping: &Mapping) -> Result<Uuid> {
    let controls = state.controls.lock().await;
    let provider = controls
        .get(&mapping.provider)
        .filter(|control| control.managed)
        .context("提供端尚未接入托管控制")?;
    let generation = provider.generation;
    let Some(revision) = mapping.applied_revision.filter(|revision| *revision > 0) else {
        return Ok(generation);
    };
    if provider
        .mapping_assignments
        .as_ref()
        .is_some_and(|installed| installed.get(&mapping.path) == Some(&revision))
    {
        return Ok(generation);
    }
    drop(controls);
    let pending = state
        .db
        .mapping_assignment_pending(
            &mapping.provider,
            &mapping.path,
            revision,
            &generation.to_string(),
        )
        .await?;
    ensure!(!pending, "等待提供端确认映射配置");
    let mut controls = state.controls.lock().await;
    let provider = controls
        .get_mut(&mapping.provider)
        .filter(|control| current(control, generation))
        .context("提供端控制代次已更换")?;
    if let Some(installed) = provider.mapping_assignments.as_mut() {
        installed
            .entry(mapping.path.clone())
            .and_modify(|known| *known = (*known).max(revision))
            .or_insert(revision);
    }
    Ok(generation)
}

pub(crate) fn current(control: &Control, generation: Uuid) -> bool {
    control.managed && control.generation == generation
}

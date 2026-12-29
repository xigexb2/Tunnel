//! 按配置版本持续推进下发、设备确认和平台发布。

use super::super::{recheck_reservation, reserve, revokes_sessions};
use crate::ApiError;
use std::{sync::Arc, time::Duration};
use tokio::task::JoinSet;
use tunnel_gateway::{NativeIngress, PortChange};
use tunnel_protocol::snapshot::Command;
use tunnel_session::{SnapshotError, State};
use tunnel_storage::{ChangePhase, MappingChange, configuration_history::Phase};

pub async fn run(state: Arc<State>, native: Arc<NativeIngress>) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let changes = match state.db.due_mapping_changes().await {
            Ok(changes) => changes,
            Err(error) => {
                tracing::warn!(%error, "读取待生效映射失败");
                continue;
            }
        };
        let mut jobs = JoinSet::new();
        for change in changes {
            let state = state.clone();
            let native = native.clone();
            jobs.spawn(async move {
                if let Err(error) = advance(&state, &native, change).await {
                    tracing::warn!(%error, "推进映射配置失败，待任务重试");
                }
            });
        }
        while let Some(result) = jobs.join_next().await {
            if let Err(error) = result {
                tracing::warn!(%error, "映射配置任务异常结束");
            }
        }
    }
}

async fn advance(
    state: &Arc<State>,
    native: &NativeIngress,
    mut change: MappingChange,
) -> anyhow::Result<()> {
    let row = &change.desired;
    let expected = match state.snapshot_generation(&row.provider).await {
        Ok(generation) => generation,
        Err(error) => return defer(state, &change, error).await,
    };
    let Some(reserved) = reserve_current(state, native, &change).await? else {
        return Ok(());
    };
    let session = expected.to_string();
    {
        let _guard = state.mapping_gate.read().await;
        if !is_current(state, &change).await? {
            return Ok(());
        }
    }
    tracing::info!(target: "tunnel_console::management", runtime_event = "console.step", revision = change.version.revision, "正在向客户端下发映射配置");
    let prepared = state
        .exchange_snapshot(
            &row.provider,
            Some(expected),
            Command::Prepare {
                version: change.version,
                target: row.target.clone(),
            },
        )
        .await;
    let generation = match prepared {
        Ok(generation) => generation,
        Err(error) => return defer(state, &change, error).await,
    };
    if change.phase == ChangePhase::Pending {
        let _guard = state.mapping_gate.write().await;
        let controls = state.controls.lock().await;
        if !controls
            .get(&row.provider)
            .is_some_and(|control| control.generation == generation)
        {
            drop(controls);
            return defer(state, &change, SnapshotError::Replaced).await;
        }
        if !state
            .db
            .set_mapping_change_phase(
                &change,
                ChangePhase::Pending,
                ChangePhase::Committed,
                0,
                "",
                &session,
            )
            .await?
        {
            return Ok(());
        }
        change.phase = ChangePhase::Committed;
    } else {
        let _guard = state.mapping_gate.read().await;
        let controls = state.controls.lock().await;
        if !controls
            .get(&row.provider)
            .is_some_and(|control| control.generation == generation)
        {
            drop(controls);
            return defer(state, &change, SnapshotError::Replaced).await;
        }
        if !state
            .db
            .mapping_attempt_receipt(&change, Phase::Prepared, &session, "recovered")
            .await?
        {
            return Ok(());
        }
    }
    if let Err(error) = state
        .exchange_snapshot(
            &row.provider,
            Some(generation),
            Command::Commit {
                version: change.version,
            },
        )
        .await
    {
        return defer(state, &change, error).await;
    }
    let _guard = state.mapping_gate.write().await;
    // 等待回执期间可能发生安全组和端口授权变更，复验时保留已占住的端口。
    if !is_current(state, &change).await? {
        return Ok(());
    }
    {
        let controls = state.controls.lock().await;
        if !controls
            .get(&row.provider)
            .is_some_and(|provider| provider.generation == generation)
        {
            drop(controls);
            return defer(state, &change, SnapshotError::Replaced).await;
        }
        if !state
            .db
            .mapping_attempt_receipt(&change, Phase::Applied, &session, "")
            .await?
        {
            return Ok(());
        }
    }
    let previous = match state.db.mapping(&change.owner, &row.path).await? {
        Some(previous) => previous,
        None => return Ok(()),
    };
    let reserved =
        match recheck_reservation(state, native, &change.owner, row, Some(reserved)).await {
            Ok(reserved) => reserved,
            Err(ApiError(_, detail)) => return delay(state, &change, detail).await,
        };
    {
        // 确认代次与短事务的提交顺序由同一把控制连接锁界定。
        let mut controls = state.controls.lock().await;
        let Some(provider) = controls
            .get_mut(&row.provider)
            .filter(|provider| provider.generation == generation)
        else {
            drop(controls);
            return defer(state, &change, SnapshotError::Replaced).await;
        };
        state
            .db
            .apply_mapping_change(&change, &previous, &session)
            .await?;
        if let Some(installed) = provider.mapping_assignments.as_mut() {
            installed.insert(row.path.clone(), change.version.revision);
        }
    }
    if previous.provider != row.provider {
        state.wake_mapping_provider(&previous.provider).await;
    }
    if revokes_sessions(&previous, row, reserved.has_backends()) {
        state.stop_route(&change.owner, &row.path).await;
    }
    if row.port.is_some() {
        native
            .publish(state, &change.owner, row.clone(), reserved)
            .await;
    }
    tracing::info!(target: "tunnel_console::management", runtime_event = "console.step", revision = change.version.revision, "客户端已确认，映射配置已生效");
    state
        .history
        .operation(&change.owner, &row.path, "mapping_apply", "success");
    Ok(())
}

async fn reserve_current(
    state: &State,
    native: &NativeIngress,
    change: &MappingChange,
) -> anyhow::Result<Option<PortChange>> {
    let _guard = state.mapping_gate.write().await;
    if !is_current(state, change).await? {
        return Ok(None);
    }
    match reserve(state, native, &change.owner, &change.desired).await {
        Ok(reserved) => Ok(Some(reserved)),
        Err(ApiError(_, detail)) => {
            delay(state, change, detail).await?;
            Ok(None)
        }
    }
}

async fn is_current(state: &State, change: &MappingChange) -> anyhow::Result<bool> {
    Ok(state
        .db
        .mapping_change(&change.owner, &change.desired.path)
        .await?
        .is_some_and(|current| current.version == change.version && current.phase == change.phase))
}

async fn delay(state: &State, change: &MappingChange, detail: &str) -> anyhow::Result<()> {
    state
        .db
        .set_mapping_change_phase(change, change.phase, change.phase, 5, detail, "")
        .await?;
    Ok(())
}

async fn defer(state: &State, change: &MappingChange, error: SnapshotError) -> anyhow::Result<()> {
    let (detail, failed) = match error {
        SnapshotError::Offline => ("等待提供端上线", None),
        SnapshotError::Unsupported(generation) => ("提供端版本不支持配置确认", Some(generation)),
        SnapshotError::Replaced => ("提供端会话已更换", None),
        SnapshotError::Unconfirmed => ("等待提供端确认", None),
        SnapshotError::Rejected(generation) => ("提供端拒绝目标，请检查本地许可", Some(generation)),
    };
    if let Some(generation) = failed.filter(|_| change.phase == ChangePhase::Pending) {
        let controls = state.controls.lock().await;
        if !controls
            .get(&change.desired.provider)
            .is_some_and(|control| control.generation == generation)
        {
            drop(controls);
            return delay(state, change, "提供端会话已更换").await;
        }
        // 拒绝和能力不匹配同样绑定代次，旧连接退出后不得结束当前操作。
        let changed = state
            .db
            .set_mapping_change_phase(
                change,
                change.phase,
                ChangePhase::Failed,
                0,
                detail,
                &generation.to_string(),
            )
            .await?;
        drop(controls);
        if changed {
            tracing::warn!(target: "tunnel_console::management", runtime_event = "console.step", revision = change.version.revision, "客户端未接受映射配置，任务终止");
        }
        return Ok(());
    }
    delay(state, change, detail).await
}

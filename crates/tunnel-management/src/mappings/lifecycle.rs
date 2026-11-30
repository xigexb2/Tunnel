//! 异步映射生效流程。数据库保存提交决定，主控制会话确认后才发布运行路由。

use super::{find, reserve, revokes_sessions, validate_port_choice, validate_transition};
use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::task::JoinSet;
use tunnel_authorization::Permission;
use tunnel_gateway::{NativeIngress, PortChange, ServerHooks};
use tunnel_protocol::snapshot::Command;
use tunnel_session::{SnapshotError, State};
use tunnel_storage::{ChangePhase, Mapping, MappingChange};
use uuid::Uuid;

const CONFLICT: ApiError = ApiError(StatusCode::CONFLICT, "映射配置版本已变化或正在应用");

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/mapping-changes", post(submit))
        .route("/api/v1/mapping-changes/{id}", get(status))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    expected_revision: String,
    mapping: Mapping,
}

async fn submit(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    headers: HeaderMap,
    Json(input): Json<Submit>,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let expected = parse_revision(&input.expected_revision)?;
    let mut row = input.mapping;
    tunnel_storage::validate_mapping(&row).map_err(failure)?;
    super::prepare_registration_hook(&hooks, &state, owner, &mut row).await?;
    let _guard = state.mapping_gate.write().await;
    let previous = find(&state, owner, &row.path).await?;
    super::ownership::require_managed(&state, owner, &row.path).await?;
    validate_edit(&state, &native, owner, &previous, &row).await?;
    let active = state
        .db
        .mapping_change(owner, &row.path)
        .await
        .map_err(failure)?;
    if let Some(change) = &active {
        if expected.checked_add(1) == Some(change.version.revision) && change.desired == row {
            let status = if change.phase.active() {
                StatusCode::ACCEPTED
            } else {
                StatusCode::OK
            };
            return Ok((status, Json(view(Some(change)))).into_response());
        }
        if change.phase.active() {
            return Err(CONFLICT);
        }
    }
    if active.as_ref().map_or(0, |change| change.version.revision) != expected {
        return Err(CONFLICT);
    }
    if previous == row
        && active
            .as_ref()
            .is_none_or(|change| change.phase == ChangePhase::Applied)
    {
        return Ok(Json(view(active.as_ref())).into_response());
    }
    let change = state
        .db
        .queue_mapping_change(owner, expected, &row)
        .await
        .map_err(failure)?
        .ok_or(CONFLICT)?;
    Ok((StatusCode::ACCEPTED, Json(view(Some(&change)))).into_response())
}

async fn status(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(operation_id): Path<Uuid>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let change = state
        .db
        .mapping_change_by_id(&account.username, operation_id)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "映射配置操作不存在"))?;
    Ok(Json(view(Some(&change))))
}

pub(super) fn view(change: Option<&MappingChange>) -> Value {
    let Some(change) = change else {
        return json!({
            "desired_revision": "0", "applied_revision": "0", "operation_id": null,
            "config_state": "applied", "config_error": null,
        });
    };
    json!({
        "desired_revision": change.version.revision.to_string(),
        "applied_revision": change.applied_revision.to_string(),
        "operation_id": change.version.operation_id,
        "config_state": change.phase.name(),
        "config_error": (!change.detail.is_empty()).then_some(&change.detail),
        "desired_mapping": (change.phase != ChangePhase::Applied).then_some(&change.desired),
    })
}

pub(super) fn parse_revision(raw: &str) -> Result<i64, ApiError> {
    raw.parse::<i64>()
        .ok()
        .filter(|revision| *revision >= 0 && revision.to_string() == raw)
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "映射配置版本无效"))
}

pub(super) async fn check_idle(state: &State, owner: &str, path: &str) -> Result<(), ApiError> {
    super::ownership::require_managed(state, owner, path).await?;
    if state
        .db
        .mapping_change(owner, path)
        .await
        .map_err(failure)?
        .is_some_and(|change| change.phase.active())
    {
        return Err(CONFLICT);
    }
    Ok(())
}

async fn validate_edit(
    state: &State,
    native: &NativeIngress,
    owner: &str,
    previous: &Mapping,
    desired: &Mapping,
) -> Result<(), ApiError> {
    validate_transition(previous, desired)?;
    if !previous.enabled || !desired.enabled {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "此入口仅编辑正在启用的映射",
        ));
    }
    validate_port_choice(native, desired)?;
    let (provider, visitor) =
        tokio::try_join!(state.db.owns_provider(owner, &desired.provider), async {
            match &desired.visitor {
                Some(visitor) => state.db.owns_visitor(owner, visitor).await,
                None => Ok(true),
            }
        })
        .map_err(failure)?;
    if !provider || !visitor {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "请选择本账号的提供端和访问端",
        ));
    }
    Ok(())
}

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
    let Some(reserved) = reserve_current(state, native, &change).await? else {
        return Ok(());
    };
    let row = &change.desired;
    let prepared = state
        .exchange_snapshot(
            &row.provider,
            None,
            Command::Prepare {
                version: change.version,
                target: row.target.parse()?,
            },
        )
        .await;
    let generation = match prepared {
        Ok(generation) => generation,
        Err(error) => return defer(state, &change, error).await,
    };
    if change.phase == ChangePhase::Pending {
        let _guard = state.mapping_gate.write().await;
        if !state
            .db
            .set_mapping_change_phase(&change, ChangePhase::Pending, ChangePhase::Committed, 0, "")
            .await?
        {
            return Ok(());
        }
        change.phase = ChangePhase::Committed;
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
    // 等待回执期间可能发生安全组和端口授权变更，在写锁内重新读取并预留。
    drop(reserved);
    if !is_current(state, &change).await? {
        return Ok(());
    }
    let previous = match state.db.mapping(&change.owner, &row.path).await? {
        Some(previous) if previous.enabled => previous,
        _ => return Ok(()),
    };
    let reserved = match reserve(state, native, &change.owner, row).await {
        Ok(reserved) => reserved,
        Err(ApiError(_, detail)) => return delay(state, &change, detail).await,
    };
    {
        // 确认代次与短事务的提交顺序由同一把控制连接锁界定。
        let controls = state.controls.lock().await;
        if !controls
            .get(&row.provider)
            .is_some_and(|provider| provider.generation == generation)
        {
            drop(controls);
            return defer(state, &change, SnapshotError::Replaced).await;
        }
        state.db.apply_mapping_change(&change, &previous).await?;
    }
    if revokes_sessions(&previous, row, reserved.has_backends()) {
        state.stop_route(&change.owner, &row.path).await;
    }
    if row.port.is_some() {
        native
            .publish(state, &change.owner, row.clone(), reserved)
            .await;
    }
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
        .set_mapping_change_phase(change, change.phase, change.phase, 5, detail)
        .await?;
    Ok(())
}

async fn defer(state: &State, change: &MappingChange, error: SnapshotError) -> anyhow::Result<()> {
    let detail = match error {
        SnapshotError::Offline => "等待提供端上线",
        SnapshotError::Unsupported => "提供端版本不支持配置确认",
        SnapshotError::Replaced => "提供端会话已更换",
        SnapshotError::Unconfirmed => "等待提供端确认",
        SnapshotError::Rejected => "提供端拒绝目标，请检查本地许可",
    };
    if change.phase == ChangePhase::Pending
        && matches!(error, SnapshotError::Unsupported | SnapshotError::Rejected)
    {
        state
            .db
            .set_mapping_change_phase(change, change.phase, ChangePhase::Failed, 0, detail)
            .await?;
        return Ok(());
    }
    delay(state, change, detail).await
}

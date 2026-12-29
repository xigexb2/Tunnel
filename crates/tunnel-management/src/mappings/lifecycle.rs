//! 异步映射生效流程。数据库保存提交决定，主控制会话确认后才发布运行路由。

use super::{
    can_read_header_values, find, header_values::redact_desired_mapping_header_values,
    validate_port_choice, validate_transition,
};
use crate::{Api, ApiError, auth, failure, role_permissions::recheck_config_write, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::{NativeIngress, ServerHooks};
use tunnel_session::State;
use tunnel_storage::{ChangePhase, Mapping, MappingChange};
use uuid::Uuid;

mod worker;
pub use worker::run;

pub(super) const CONFLICT: ApiError =
    ApiError(StatusCode::CONFLICT, "映射配置版本已变化或正在应用");

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/mapping-changes", post(submit))
        .route("/api/v1/mapping-changes/{id}", get(status))
        .route("/api/v1/mapping-actions/batch", post(super::batch::apply))
        .route(
            "/api/v1/mapping-actions/delete-preview/{*path}",
            get(super::deletion::preview),
        )
        .merge(super::rollback::router())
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
    Extension(permissions): Extension<crate::RolePermissions>,
    headers: HeaderMap,
    Json(input): Json<Submit>,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let expected = parse_revision(&input.expected_revision)?;
    let mut row = input.mapping;
    super::validation::validate(&row)?;
    super::prepare_registration_hook(&hooks, &state, owner, &mut row).await?;
    let _guard = state.mapping_gate.write().await;
    recheck_config_write(
        &permissions,
        &state,
        &headers,
        owner,
        "/api/v1/mapping-changes",
        &Method::POST,
    )
    .await?;
    let previous = find(&state, owner, &row.path).await?;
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
    let reservation = if row.provider == tunnel_storage::SERVER_PROVIDER {
        Some(super::reserve(&state, &native, owner, &row).await?)
    } else {
        None
    };
    let change = state
        .db
        .queue_mapping_change(owner, expected, &row)
        .await
        .map_err(failure)?
        .ok_or(CONFLICT)?;
    if let Some(reservation) = reservation {
        publish_direct(&state, &native, owner, &previous, row, reservation).await;
        return Ok(Json(view(Some(&change))).into_response());
    }
    Ok((StatusCode::ACCEPTED, Json(view(Some(&change)))).into_response())
}

async fn status(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<crate::RolePermissions>,
    headers: HeaderMap,
    Path(operation_id): Path<Uuid>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    let change = state
        .db
        .mapping_change_by_id(&account.username, operation_id)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "映射配置操作不存在"))?;
    let mut result = view(Some(&change));
    if !can_read_header_values(&permissions, &account).await {
        redact_desired_mapping_header_values(&mut result);
    }
    Ok(Json(result))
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

pub(super) fn merge(item: &mut Value, change: Option<&MappingChange>) {
    if let (Some(fields), Value::Object(config)) = (item.as_object_mut(), view(change)) {
        fields.extend(config);
    }
}

pub(super) async fn attach(
    state: &State,
    owner: &str,
    path: &str,
    item: &mut Value,
) -> Result<(), ApiError> {
    let change = state
        .db
        .mapping_change(owner, path)
        .await
        .map_err(failure)?;
    merge(item, change.as_ref());
    Ok(())
}

pub(super) async fn operation_id(
    state: &State,
    owner: &str,
    path: &str,
) -> Result<Option<Uuid>, ApiError> {
    Ok(load_and_wake(state, owner, path)
        .await?
        .map(|change| change.version.operation_id))
}

/// 同步写入后读取最新版本并通知提供端，响应与通知共用同一份变更记录。
pub(super) async fn load_and_wake(
    state: &State,
    owner: &str,
    path: &str,
) -> Result<Option<MappingChange>, ApiError> {
    let change = state
        .db
        .mapping_change(owner, path)
        .await
        .map_err(failure)?;
    if let Some(change) = &change
        && change.desired.provider != tunnel_storage::SERVER_PROVIDER
    {
        state.wake_mapping_provider(&change.desired.provider).await;
    }
    Ok(change)
}

pub(super) fn parse_revision(raw: &str) -> Result<i64, ApiError> {
    raw.parse::<i64>()
        .ok()
        .filter(|revision| *revision >= 0 && revision.to_string() == raw)
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "映射配置版本无效"))
}

pub(super) fn validate_revision(
    change: Option<&MappingChange>,
    expected: i64,
) -> Result<(), ApiError> {
    if change.map_or(0, |change| change.version.revision) != expected {
        return Err(CONFLICT);
    }
    Ok(())
}

pub(super) async fn check_expected_revision(
    state: &State,
    owner: &str,
    path: &str,
    expected: Option<i64>,
) -> Result<(), ApiError> {
    if let Some(expected) = expected {
        let current = state
            .db
            .mapping_change(owner, path)
            .await
            .map_err(failure)?;
        validate_revision(current.as_ref(), expected)?;
    }
    Ok(())
}

pub(crate) async fn check_idle(state: &State, owner: &str, path: &str) -> Result<(), ApiError> {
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

pub(super) async fn validate_edit(
    state: &State,
    native: &NativeIngress,
    owner: &str,
    previous: &Mapping,
    desired: &Mapping,
) -> Result<(), ApiError> {
    validate_transition(previous, desired)?;
    if !desired.enabled {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "此入口仅提交启用状态的映射配置",
        ));
    }
    validate_port_choice(native, desired)?;
    super::relay::validate_mapping(state, owner, desired).await?;
    if desired.provider != tunnel_storage::SERVER_PROVIDER
        && !state
            .db
            .owns_native_client(owner, &desired.provider)
            .await
            .map_err(failure)?
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "请选择本账号的提供端"));
    }
    Ok(())
}

/// 已持有映射写锁且本地版本提交成功，直接更新监听并唤醒已被切换的旧提供端。
pub(super) async fn publish_direct(
    state: &Arc<State>,
    native: &NativeIngress,
    owner: &str,
    previous: &Mapping,
    row: Mapping,
    reserved: tunnel_gateway::PortChange,
) {
    if super::revokes_sessions(previous, &row, reserved.has_backends()) {
        state.stop_route(owner, &row.path).await;
    }
    native.publish(state, owner, row, reserved).await;
    if previous.provider != tunnel_storage::SERVER_PROVIDER {
        state.wake_mapping_provider(&previous.provider).await;
    }
}

//! 按所属穿透映射管理每台设备的访问授权和监听配置。

use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, put},
};
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::VisitorInput;
use uuid::Uuid;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/mapping-visitors/{path}", get(list))
        .route(
            "/api/v1/mapping-visitors/{path}/{device}",
            put(save).delete(remove),
        )
}

async fn list(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    tunnel_protocol::validate_path(&path).map_err(failure)?;
    let _guard = state.mapping_gate.read().await;
    let owner = &account.username;
    if state
        .db
        .mapping(owner, &path)
        .await
        .map_err(failure)?
        .is_none_or(|row| row.port.is_some())
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "访问者映射不存在"));
    }
    let rows = state
        .db
        .visitor_access_list(owner, &path)
        .await
        .map_err(failure)?;
    Ok(Json(json!(rows)))
}

async fn save(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path((path, device)): Path<(String, Uuid)>,
    Json(input): Json<VisitorInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let device = device.to_string();
    let _guard = state.mapping_gate.write().await;
    let Some(operation) = state
        .db
        .save_visitor_access(owner, &path, &device, &input)
        .await
        .map_err(failure)?
    else {
        return Err(ApiError(StatusCode::NOT_FOUND, "访问者映射不存在"));
    };
    if !input.enabled || input.listen.is_none() {
        state.stop_visitor_route(owner, &path, &device).await;
    }
    state
        .history
        .operation(owner, &path, "visitor_access_saved", "success");
    Ok(Json(json!({
        "enabled": input.enabled,
        "operation_id": operation.operation_id,
        "revision": operation.revision.to_string(),
    })))
}

async fn remove(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path((path, device)): Path<(String, Uuid)>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let device = device.to_string();
    let _guard = state.mapping_gate.write().await;
    let Some(operation) = state
        .db
        .remove_visitor_access(owner, &path, &device)
        .await
        .map_err(failure)?
    else {
        return Err(ApiError(StatusCode::NOT_FOUND, "访问授权不存在"));
    };
    state.stop_visitor_route(owner, &path, &device).await;
    state
        .history
        .operation(owner, &path, "revoke_visitor_grant", "success");
    Ok(Json(json!({
        "deleted": true,
        "operation_id": operation.operation_id,
        "revision": operation.revision.to_string(),
    })))
}

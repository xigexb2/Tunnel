//! 从当前映射生命周期内的实际版本提交回滚。

use super::{find, lifecycle, prepare_registration_hook, reserve};
use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::{NativeIngress, ServerHooks};
use tunnel_session::State;
use tunnel_storage::MappingChange;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/mapping-versions/{*path}", get(versions))
        .route("/api/v1/mapping-rollbacks/{*path}", post(rollback))
}

async fn versions(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Api {
    let path = format!("/{path}");
    let _guard = state.mapping_gate.read().await;
    let account = auth(&state, &headers, Permission::Read).await?;
    find(&state, &account.username, &path).await?;
    let (current, items) = tokio::try_join!(
        state.db.mapping_change(&account.username, &path),
        state.db.mapping_versions(&account.username, &path),
    )
    .map_err(failure)?;
    Ok(Json(json!({
        "desired_revision": current.as_ref().map_or(0, |entry| entry.version.revision).to_string(),
        "applied_revision": current.as_ref().map_or(0, |entry| entry.applied_revision).to_string(),
        "items": items,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RollbackInput {
    expected_revision: String,
    target_revision: String,
}

async fn rollback(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(input): Json<RollbackInput>,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    let path = format!("/{path}");
    let expected = lifecycle::parse_revision(&input.expected_revision)?;
    let target = lifecycle::parse_revision(&input.target_revision)?;
    if target == 0 || target >= expected {
        return Err(ApiError(StatusCode::CONFLICT, "请选择较早的已生效映射版本"));
    }
    let (owner, mut desired) = {
        let _guard = state.mapping_gate.read().await;
        let owner = auth(&state, &headers, Permission::Configure)
            .await?
            .username;
        find(&state, &owner, &path).await?;
        if let Some(replay) = check_head(&state, &owner, &path, expected, target).await? {
            return Ok(response(&replay));
        }
        let desired = state
            .db
            .mapping_version(&owner, &path, target)
            .await
            .map_err(failure)?
            .ok_or(ApiError(StatusCode::NOT_FOUND, "映射历史版本不存在"))?
            .mapping;
        (owner, desired)
    };
    tunnel_storage::validate_mapping(&desired).map_err(failure)?;
    prepare_registration_hook(&hooks, &state, &owner, &mut desired).await?;

    let guard = state.mapping_gate.write().await;
    let account = auth(&state, &headers, Permission::Configure).await?;
    if account.username != owner {
        return Err(lifecycle::CONFLICT);
    }
    let current = find(&state, &owner, &path).await?;
    if let Some(replay) = check_head(&state, &owner, &path, expected, target).await? {
        return Ok(response(&replay));
    }
    if !current.enabled {
        return Err(ApiError(StatusCode::CONFLICT, "请先启用当前映射再执行回滚"));
    }
    lifecycle::validate_edit(&state, &native, &owner, &current, &desired).await?;
    let reserved = reserve(&state, &native, &owner, &desired).await?;
    let change = state
        .db
        .queue_mapping_rollback(&owner, expected, target, &desired)
        .await
        .map_err(failure)?
        .ok_or(lifecycle::CONFLICT)?;
    drop(reserved);
    drop(guard);
    state.wake_mapping_provider(&desired.provider).await;
    Ok(response(&change))
}

async fn check_head(
    state: &State,
    owner: &str,
    path: &str,
    expected: i64,
    target: i64,
) -> Result<Option<MappingChange>, ApiError> {
    let head = state
        .db
        .mapping_change(owner, path)
        .await
        .map_err(failure)?
        .ok_or(lifecycle::CONFLICT)?;
    if expected.checked_add(1) == Some(head.version.revision)
        && state
            .db
            .mapping_rollback_matches(&head, target)
            .await
            .map_err(failure)?
    {
        return Ok(Some(head));
    }
    if head.phase.active() || head.version.revision != expected {
        return Err(lifecycle::CONFLICT);
    }
    Ok(None)
}

fn response(change: &MappingChange) -> Response {
    let status = if change.phase.active() {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    (status, Json(lifecycle::view(Some(change)))).into_response()
}

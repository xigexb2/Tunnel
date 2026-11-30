//! 删除前提供映射快照和连接影响，确认时校验期望与实际版本。

use super::{find, lifecycle, not_found};
use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::{CloseMapping, NativeIngress, ServerHooks};
use tunnel_session::State;

#[derive(Deserialize)]
pub(crate) struct Precondition {
    expected_revision: Option<String>,
    expected_applied_revision: Option<String>,
}

impl Precondition {
    fn revisions(&self) -> Result<Option<(i64, i64)>, ApiError> {
        match (&self.expected_revision, &self.expected_applied_revision) {
            (Some(desired), Some(applied)) => Ok(Some((
                lifecycle::parse_revision(desired)?,
                lifecycle::parse_revision(applied)?,
            ))),
            (None, None) => Ok(None),
            _ => Err(ApiError(
                StatusCode::BAD_REQUEST,
                "删除确认需要同时提供期望版本和生效版本",
            )),
        }
    }
}

pub(super) async fn preview(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let path = format!("/{path}");
    let _guard = state.mapping_gate.read().await;
    let row = find(&state, owner, &path).await?;
    let (desired, applied) = get_revisions(&state, owner, &path).await?;
    let active = state.route_metric(owner, &path).await.map_or(0, |metrics| {
        metrics.active.saturating_add(metrics.p2p.active)
    });
    let listening = row.port.is_some() && native.listening(owner, &path).await;
    let visitors = if row.port.is_none() {
        state
            .db
            .mapping_visitor_configuration(owner, &path)
            .await
            .map_err(failure)?
            .len()
    } else {
        0
    };
    Ok(Json(json!({
        "path": path,
        "label": row.label,
        "kind": row.kind,
        "port": row.port,
        "listening": listening,
        "active_sessions": active,
        "visitor_entries": visitors,
        "expected_revision": desired.to_string(),
        "expected_applied_revision": applied.to_string()
    })))
}

async fn get_revisions(state: &State, owner: &str, path: &str) -> Result<(i64, i64), ApiError> {
    let change = state
        .db
        .mapping_change(owner, path)
        .await
        .map_err(failure)?;
    Ok(change.map_or((0, 0), |change| {
        (change.version.revision, change.applied_revision)
    }))
}

pub(crate) async fn delete_mapping(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Query(input): Query<Precondition>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let path = format!("/{path}");
    let expected = input.revisions()?;
    let guard = state.mapping_gate.write().await;
    let row = find(&state, owner, &path).await?;
    if let Some(expected) = expected
        && expected != get_revisions(&state, owner, &path).await?
    {
        return Err(lifecycle::CONFLICT);
    }
    let deleted = if row.port.is_some() {
        state.db.delete_native_mapping(owner, &path).await
    } else {
        state.db.delete_mapping(owner, &path).await
    }
    .map_err(failure)?;
    if !deleted {
        return Err(not_found());
    }
    state.forget_route(owner, &path).await;
    if row.port.is_some() {
        native.remove(owner, path.clone()).await;
        state
            .db
            .finish_native_mapping_receipt(owner, &path, None, true)
            .await
            .map_err(failure)?;
    }
    let operation = lifecycle::operation_id(&state, owner, &path).await?;
    drop(guard);
    if row.enabled {
        hooks.notify_mapping_closed(
            &state,
            owner,
            (&row).into(),
            operation,
            CloseMapping::Delete,
        );
    }
    Ok(Json(json!({ "deleted": true, "operation_id": operation })))
}

//! 保留映射生效与释放入口的原子边界，关闭通知在释放写锁后发送。

use super::{find, not_found, prepare_registration_hook, reserve};
use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::{NativeIngress, ServerHooks};
use tunnel_session::State;

#[derive(Deserialize)]
pub(crate) struct Toggle {
    enabled: bool,
}

pub(crate) async fn toggle(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(input): Json<Toggle>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let path = format!("/{path}");
    let snapshot = find(&state, owner, &path).await?;
    let changed = snapshot.enabled != input.enabled;
    let mut row = snapshot.clone();
    row.enabled = input.enabled;
    if changed && row.enabled {
        prepare_registration_hook(&hooks, &state, owner, &mut row).await?;
    }
    let guard = state.mapping_gate.write().await;
    if find(&state, owner, &path).await? != snapshot {
        return Err(ApiError(StatusCode::CONFLICT, "映射已变更，请刷新后重试"));
    }
    if row.label != snapshot.label
        && state
            .db
            .mapping_ownership(owner, &path)
            .await
            .map_err(failure)?
            .is_some()
    {
        row.label.clone_from(&snapshot.label);
    }
    if row.port.is_some() {
        let change = reserve(&state, &native, owner, &row).await?;
        if changed {
            state
                .db
                .update_native_mapping(owner, &row)
                .await
                .map_err(failure)?;
        }
        if !row.enabled {
            state.stop_route(owner, &path).await;
        }
        native.publish(&state, owner, row, change).await;
    } else if changed {
        state
            .db
            .update_mapping(owner, &row)
            .await
            .map_err(failure)?
            .ok_or_else(not_found)?;
        if !row.enabled {
            state.stop_route(owner, &path).await;
        }
    }
    drop(guard);
    if changed && !input.enabled {
        hooks.close_mapping(&state, owner, (&snapshot).into()).await;
    }
    Ok(Json(json!({ "enabled": input.enabled })))
}

pub(crate) async fn delete_mapping(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let path = format!("/{path}");
    let guard = state.mapping_gate.write().await;
    let row = find(&state, owner, &path).await?;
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
        native.remove(owner, path).await;
    }
    drop(guard);
    hooks.close_mapping(&state, owner, (&row).into()).await;
    Ok(Json(json!({ "deleted": true })))
}

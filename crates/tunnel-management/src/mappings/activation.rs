//! 保留映射生效与释放入口的原子边界，关闭通知在释放写锁后发送。

use super::{find, lifecycle, not_found, prepare_registration_hook, reserve};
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
use tunnel_gateway::{CloseMapping, NativeIngress, ServerHooks};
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
    let action = if row.enabled { "enable" } else { "disable" };
    if changed && row.enabled {
        prepare_registration_hook(&hooks, &state, owner, &mut row).await?;
    }
    let guard = state.mapping_gate.write().await;
    if find(&state, owner, &path).await? != snapshot {
        return Err(ApiError(StatusCode::CONFLICT, "映射已变更，请刷新后重试"));
    }
    let current = state
        .db
        .mapping_change(owner, &path)
        .await
        .map_err(failure)?;
    let active = current.as_ref().filter(|change| change.phase.active());
    if row.enabled {
        if let Some(change) = active {
            if !snapshot.enabled && change.desired.enabled {
                let mut result = json!({ "enabled": snapshot.enabled });
                lifecycle::merge(&mut result, Some(change));
                return Ok(Json(result));
            }
            return Err(lifecycle::CONFLICT);
        }
        if changed {
            let _reservation = reserve(&state, &native, owner, &row).await?;
            let pending = state
                .db
                .queue_mapping_activation(owner, &row, "enable")
                .await
                .map_err(failure)?
                .ok_or(lifecycle::CONFLICT)?;
            let mut result = json!({ "enabled": snapshot.enabled });
            lifecycle::merge(&mut result, Some(&pending));
            return Ok(Json(result));
        }
    }
    if !row.enabled && !changed && active.is_some() {
        state
            .db
            .cancel_mapping_activation(owner, &row)
            .await
            .map_err(failure)?;
        if row.port.is_some() {
            state
                .db
                .finish_native_mapping_receipt(owner, &path, None, true)
                .await
                .map_err(failure)?;
        }
        let operation = lifecycle::operation_id(&state, owner, &path).await?;
        return Ok(Json(json!({ "enabled": false, "operation_id": operation })));
    }
    if row.port.is_some() {
        let change = reserve(&state, &native, owner, &row).await?;
        if changed {
            state
                .db
                .update_native_mapping(owner, &row, action)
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
            .update_mapping(owner, &row, action)
            .await
            .map_err(failure)?
            .ok_or_else(not_found)?;
        if !row.enabled {
            state.stop_route(owner, &path).await;
        }
    }
    let operation = if changed {
        super::lifecycle::operation_id(&state, owner, &path).await?
    } else {
        None
    };
    drop(guard);
    if changed && !input.enabled {
        hooks.notify_mapping_closed(
            &state,
            owner,
            (&snapshot).into(),
            operation,
            CloseMapping::Disable,
        );
    }
    Ok(Json(
        json!({ "enabled": input.enabled, "operation_id": operation }),
    ))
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
        native.remove(owner, path.clone()).await;
        state
            .db
            .finish_native_mapping_receipt(owner, &path, None, true)
            .await
            .map_err(failure)?;
    }
    let operation = super::lifecycle::operation_id(&state, owner, &path).await?;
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

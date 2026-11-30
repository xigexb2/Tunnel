//! 保留映射生效与释放入口的原子边界，关闭通知在释放写锁后发送。

use super::{find, lifecycle, not_found, prepare_registration_hook, reserve};
use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tunnel_authorization::Permission;
use tunnel_gateway::{CloseMapping, NativeIngress, ServerHooks};
use tunnel_session::State;

#[derive(Deserialize)]
pub(crate) struct Toggle {
    enabled: bool,
    disable_mode: Option<DisableMode>,
    drain_seconds: Option<u16>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum DisableMode {
    Force,
    Drain,
}

impl Toggle {
    fn drain_duration(&self, kind: &str) -> Result<Option<Duration>, ApiError> {
        let bad = |detail| ApiError(StatusCode::BAD_REQUEST, detail);
        if self.enabled && (self.disable_mode.is_some() || self.drain_seconds.is_some()) {
            return Err(bad("启用映射时不接受停用参数"));
        }
        if matches!(self.disable_mode, Some(DisableMode::Drain)) {
            if !matches!(kind, "tcp" | "stcp") {
                return Err(bad("仅 TCP 和 STCP 映射支持排空"));
            }
            let seconds = self.drain_seconds.unwrap_or(30);
            if !(1..=300).contains(&seconds) {
                return Err(bad("排空时限须在 1 至 300 秒之间"));
            }
            return Ok(Some(Duration::from_secs(u64::from(seconds))));
        }
        if self.drain_seconds.is_some() {
            return Err(bad("仅排空模式接受排空时限"));
        }
        Ok(None)
    }

    fn response(
        &self,
        operation: Option<uuid::Uuid>,
        drain_until: Option<i64>,
    ) -> Json<serde_json::Value> {
        let mut value = json!({ "enabled": self.enabled, "operation_id": operation });
        if !self.enabled {
            value["disable_mode"] = json!(self.disable_mode.unwrap_or(DisableMode::Force));
            value["drain_until"] = json!(drain_until);
        }
        Json(value)
    }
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
    let drain = input.drain_duration(&snapshot.kind)?;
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
        let drain_until = finish_disable(&state, owner, &path, drain, false).await;
        return Ok(input.response(operation, drain_until));
    }
    let mut drain_until = None;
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
            drain_until = finish_disable(&state, owner, &path, drain, changed).await;
        }
        if !row.enabled && drain.is_some() {
            native.drain_disabled(&state, owner, &path).await;
        } else {
            native.publish(&state, owner, row, change).await;
        }
    } else {
        if changed {
            state
                .db
                .update_mapping(owner, &row, action)
                .await
                .map_err(failure)?
                .ok_or_else(not_found)?;
        }
        if !row.enabled {
            drain_until = finish_disable(&state, owner, &path, drain, changed).await;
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
    Ok(input.response(operation, drain_until))
}

async fn finish_disable(
    state: &State,
    owner: &str,
    path: &str,
    drain: Option<Duration>,
    changed: bool,
) -> Option<i64> {
    match drain {
        Some(duration) if changed => state.drain_route(owner, path, duration).await,
        Some(_) => state.drain_until(owner, path).await,
        None => {
            state.stop_route(owner, path).await;
            None
        }
    }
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

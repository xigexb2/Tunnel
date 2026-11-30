//! 映射变更校验账号及监听资格，在持久化后发布运行快照。

use super::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::{NativeIngress, PortChange, PortError};
use tunnel_session::State;
use tunnel_storage::{self as store, Mapping};

pub(super) mod plan;
pub(crate) mod quota;

#[derive(Deserialize)]
pub(super) struct Toggle {
    enabled: bool,
}

pub(super) async fn mappings(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    let (mut rows, ports) = tokio::try_join!(
        state.db.mappings(&account.username),
        state.db.native_mappings(&account.username),
    )
    .map_err(failure)?;
    rows.extend(ports);
    rows.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    let mut response = Vec::with_capacity(rows.len());
    for row in rows {
        let listening = row.port.is_some() && native.listening(&account.username, &row.path).await;
        response.push(view(&row, listening));
    }
    Ok(Json(Value::Array(response)))
}

pub(super) async fn create_mapping(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Json(row): Json<Mapping>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    store::validate_mapping(&row).map_err(failure)?;
    let _guard = state.mapping_gate.write().await;
    if state
        .db
        .mapping(owner, &row.path)
        .await
        .map_err(failure)?
        .is_some()
    {
        return Err(ApiError(StatusCode::CONFLICT, "映射标识已经存在"));
    }
    validate_port_choice(&native, &row)?;
    if !row.enabled
        && row.port.is_some()
        && !state
            .db
            .native_port_permitted(owner, &row)
            .await
            .map_err(failure)?
    {
        return Err(pool_denied());
    }
    let change = reserve(&state, &native, owner, &row).await?;
    let secret = if row.port.is_some() {
        state
            .db
            .create_native_mapping(owner, &row)
            .await
            .map_err(failure)?;
        None
    } else {
        store::create_mapping(&state.db, owner, &row)
            .await
            .map_err(failure)?
    };
    let mut result = view(&row, row.port.is_some() && row.enabled);
    if let Some(secret) = secret {
        result["access_key"] = json!(secret);
        state
            .history
            .operation(owner, &row.path, "create_private", "success");
    }
    if row.port.is_some() {
        native.publish(&state, owner, row, change).await;
    }
    Ok(Json(result))
}

pub(super) async fn toggle(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(input): Json<Toggle>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let path = format!("/{path}");
    let _guard = state.mapping_gate.write().await;
    let mut row = find(&state, owner, &path).await?;
    let changed = row.enabled != input.enabled;
    row.enabled = input.enabled;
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
            .toggle_mapping(owner, &path, row.enabled)
            .await
            .map_err(failure)?;
        if !row.enabled {
            state.stop_route(owner, &path).await;
        }
    }
    Ok(Json(json!({ "enabled": input.enabled })))
}

pub(super) async fn update_mapping(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(row): Json<Mapping>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    if row.path != format!("/{path}") {
        return Err(ApiError(StatusCode::BAD_REQUEST, "映射标识不可修改"));
    }
    store::validate_mapping(&row).map_err(failure)?;
    let _guard = state.mapping_gate.write().await;
    let previous = find(&state, owner, &row.path).await?;
    validate_transition(&previous, &row)?;
    if row.port != previous.port {
        validate_port_choice(&native, &row)?;
    }
    if !row.enabled
        && row.port.is_some()
        && (row.port != previous.port || row.provider != previous.provider)
    {
        let backends = state
            .db
            .native_route_backends(owner, &row.path)
            .await
            .map_err(failure)?;
        if !state
            .db
            .native_port_permitted_for(owner, &row, &backends)
            .await
            .map_err(failure)?
        {
            return Err(pool_denied());
        }
    }
    let change = reserve(&state, &native, owner, &row).await?;
    let grouped = change.has_backends();
    if row.port.is_some() {
        if previous != row {
            state
                .db
                .update_native_mapping(owner, &row)
                .await
                .map_err(failure)?;
        }
    } else if state
        .db
        .update_mapping(owner, &row)
        .await
        .map_err(failure)?
        .is_none()
    {
        return Err(not_found());
    }
    // 普通目标更新保留旧会话。停用、变更授权设备或业务协议时立即撤销旧会话。
    if revokes_sessions(&previous, &row, grouped) {
        state.stop_route(owner, &row.path).await;
    }
    let result = view(&row, row.port.is_some() && row.enabled);
    if row.port.is_some() {
        native.publish(&state, owner, row, change).await;
    }
    Ok(Json(result))
}

fn validate_transition(previous: &Mapping, desired: &Mapping) -> Result<(), ApiError> {
    if previous.port.is_some() != desired.port.is_some() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "请新建映射以切换入口类型",
        ));
    }
    if previous.kind != desired.kind
        && [&previous.kind, &desired.kind]
            .into_iter()
            .any(|kind| tunnel_protocol::PrivateKind::from_name(kind).is_some())
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "私有业务类型不可修改，请新建映射",
        ));
    }
    Ok(())
}

fn revokes_sessions(previous: &Mapping, row: &Mapping, grouped: bool) -> bool {
    !row.enabled
        || row.provider != previous.provider
        || row.visitor != previous.visitor
        || row.kind != previous.kind
        || row.proxy_protocol != previous.proxy_protocol
        || (grouped && row.target != previous.target)
}

pub(super) async fn delete_mapping(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let path = format!("/{path}");
    let _guard = state.mapping_gate.write().await;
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
    Ok(Json(json!({ "deleted": true })))
}

async fn find(state: &State, owner: &str, path: &str) -> Result<Mapping, ApiError> {
    state
        .db
        .mapping(owner, path)
        .await
        .map_err(failure)?
        .ok_or_else(not_found)
}

fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "映射不存在")
}

fn view(row: &Mapping, listening: bool) -> Value {
    let mut result = json!(row);
    if row.port.is_some() {
        result["listening"] = json!(listening);
    }
    result
}

fn validate_port_choice(native: &NativeIngress, row: &Mapping) -> Result<(), ApiError> {
    if let Some(port) = row.port {
        let config = native
            .config()
            .ok_or(ApiError(StatusCode::CONFLICT, "服务端未开启原生端口入口"))?;
        if !config.allows_port(port) {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "端口不在服务端允许范围内",
            ));
        }
    }
    Ok(())
}

async fn reserve(
    state: &State,
    native: &NativeIngress,
    owner: &str,
    row: &Mapping,
) -> Result<PortChange, ApiError> {
    if row.port.is_some()
        && !state
            .db
            .owns_provider(owner, &row.provider)
            .await
            .map_err(failure)?
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "请选择本账号的提供端"));
    }
    if row.port.is_some()
        && !state
            .db
            .native_port_available(owner, row)
            .await
            .map_err(failure)?
    {
        return Err(ApiError(StatusCode::CONFLICT, "该协议端口已分配"));
    }
    native
        .prepare_managed(state, owner, row)
        .await
        .map_err(port_error)
}

pub(super) fn port_error(error: PortError) -> ApiError {
    match error {
        PortError::Disabled => ApiError(StatusCode::CONFLICT, "服务端未开启原生端口入口"),
        PortError::OutsideRange => ApiError(StatusCode::BAD_REQUEST, "端口不在服务端允许范围内"),
        PortError::PoolDenied => pool_denied(),
        PortError::Storage(error) => failure(error),
        PortError::ProviderLimit => ApiError(StatusCode::CONFLICT, "提供端已达到原生端口数量上限"),
        PortError::Limit => ApiError(StatusCode::SERVICE_UNAVAILABLE, "原生监听数量已达上限"),
        PortError::Bind(error) => {
            tracing::debug!(%error, "原生端口预留失败");
            ApiError(StatusCode::CONFLICT, "无法绑定该端口，请检查是否已被占用")
        }
    }
}

pub(super) fn pool_denied() -> ApiError {
    ApiError(StatusCode::FORBIDDEN, "端口池未向该账号或提供端授权此端口")
}

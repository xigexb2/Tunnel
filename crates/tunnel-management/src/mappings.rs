//! 映射变更校验账号及监听资格，在持久化后发布运行快照。

use super::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde_json::{Value, json};
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::{CloseMapping, NativeIngress, PortError, ServerHooks};
use tunnel_session::State;
use tunnel_storage::{self as store, Mapping};

mod activation;
pub(crate) mod lifecycle;
mod list;
mod reservations;
use reservations::{recheck_reservation, reserve};
pub(super) mod plan;
pub(crate) mod quota;
pub(crate) mod relay;

pub(super) use activation::{delete_mapping, toggle};
pub(super) use list::mappings;

pub(super) async fn create_mapping(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    headers: HeaderMap,
    Json(mut row): Json<Mapping>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    store::validate_mapping(&row).map_err(failure)?;
    if !row.enabled {
        relay::validate(
            &state,
            owner,
            row.relay_protocol,
            row.relay_compression,
            std::iter::once(row.provider.as_str()),
        )
        .await?;
    }
    prepare_registration_hook(&hooks, &state, owner, &mut row).await?;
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
    let mut result = view(
        &state,
        &row,
        row.port.is_some() && row.enabled,
        std::iter::empty(),
    )
    .await;
    if let Some(secret) = secret {
        result["access_key"] = json!(secret);
        state
            .history
            .operation(owner, &row.path, "create_private", "success");
    }
    let path = row.path.clone();
    if row.port.is_some() {
        native.publish(&state, owner, row, change).await;
        result["listening"] = json!(native.listening(owner, &path).await);
    }
    result["operation_id"] = json!(lifecycle::operation_id(&state, owner, &path).await?);
    Ok(Json(result))
}

pub(super) async fn update_mapping(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(mut row): Json<Mapping>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    if row.path != format!("/{path}") {
        return Err(ApiError(StatusCode::BAD_REQUEST, "映射标识不可修改"));
    }
    store::validate_mapping(&row).map_err(failure)?;
    let snapshot = find(&state, owner, &row.path).await?;
    if row.enabled && row != snapshot {
        prepare_registration_hook(&hooks, &state, owner, &mut row).await?;
    }
    let guard = state.mapping_gate.write().await;
    let previous = find(&state, owner, &row.path).await?;
    lifecycle::check_idle(&state, owner, &row.path).await?;
    if previous != snapshot {
        return Err(ApiError(StatusCode::CONFLICT, "映射已变更，请刷新后重试"));
    }
    validate_transition(&previous, &row)?;
    if !row.enabled
        && (row.relay_protocol != previous.relay_protocol
            || row.relay_compression != previous.relay_compression)
    {
        relay::validate_mapping(&state, owner, &row).await?;
    }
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
    let backends = if grouped {
        state
            .db
            .native_route_backends(owner, &row.path)
            .await
            .map_err(failure)?
    } else {
        Vec::new()
    };
    if row.port.is_some() {
        if previous != row {
            state
                .db
                .update_native_mapping(owner, &row, "update")
                .await
                .map_err(failure)?;
        }
    } else if state
        .db
        .update_mapping(owner, &row, "update")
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
    let providers = backends.iter().map(|member| member.provider.as_str());
    let mut result = view(&state, &row, row.port.is_some() && row.enabled, providers).await;
    let changed = previous != row;
    let provider_changed = previous.provider != row.provider;
    let path = row.path.clone();
    let closed = previous.enabled && !row.enabled;
    if row.port.is_some() {
        native.publish(&state, owner, row, change).await;
        result["listening"] = json!(native.listening(owner, &path).await);
    }
    let operation = if changed {
        let operation = lifecycle::operation_id(&state, owner, &path).await?;
        result["operation_id"] = json!(operation);
        if provider_changed {
            state.wake_mapping_provider(&previous.provider).await;
        }
        operation
    } else {
        None
    };
    drop(guard);
    if closed {
        hooks.notify_mapping_closed(
            &state,
            owner,
            (&previous).into(),
            operation,
            CloseMapping::Disable,
        );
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

async fn prepare_registration_hook(
    hooks: &ServerHooks,
    state: &State,
    owner: &str,
    row: &mut Mapping,
) -> Result<(), ApiError> {
    if !hooks.register_mapping_enabled() {
        return Ok(());
    }
    let provider_owned = state
        .db
        .owns_provider(owner, &row.provider)
        .await
        .map_err(failure)?;
    let visitor_owned = match &row.visitor {
        Some(visitor) => state
            .db
            .owns_visitor(owner, visitor)
            .await
            .map_err(failure)?,
        None => true,
    };
    if !(provider_owned && visitor_owned) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "请选择本账号所属的设备"));
    }
    if let Some(label) = hooks
        .register_mapping(state, owner, (&*row).into(), &row.label)
        .await
        .map_err(|_| ApiError(StatusCode::UNPROCESSABLE_ENTITY, "映射未通过注册策略"))?
    {
        row.label = label;
    }
    Ok(())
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

async fn view<'a>(
    state: &State,
    row: &'a Mapping,
    listening: bool,
    extra_providers: impl Iterator<Item = &'a str> + Send,
) -> Value {
    let mut result = json!(row);
    let controls = state.controls.lock().await;
    let providers: Vec<_> = std::iter::once(row.provider.as_str())
        .chain(extra_providers)
        .map(|id| controls.get(id))
        .collect();
    result["effective_relay_protocol"] = json!(relay::effective(
        state,
        row.relay_protocol,
        providers
            .iter()
            .map(|provider| provider.and_then(|control| control.relay_protocols)),
    ));
    result["effective_relay_compression"] = json!(relay::effective_compression(
        row.relay_compression,
        providers
            .into_iter()
            .map(|provider| provider.and_then(|control| control.relay_compression)),
    ));
    result["relay_protocol_source"] = json!(relay::source(row.relay_protocol));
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

pub(super) fn port_error(error: PortError) -> ApiError {
    match error {
        PortError::Disabled => ApiError(StatusCode::CONFLICT, "服务端未开启原生端口入口"),
        PortError::OutsideRange => ApiError(StatusCode::BAD_REQUEST, "端口不在服务端允许范围内"),
        PortError::PoolDenied => pool_denied(),
        PortError::Storage(error) => failure(error),
        PortError::ProviderLimit => ApiError(StatusCode::CONFLICT, "提供端已达到原生端口数量上限"),
        PortError::ProxyDestination => {
            ApiError(StatusCode::CONFLICT, "UDP PROXY v2 需要原生端口监听具体 IP")
        }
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

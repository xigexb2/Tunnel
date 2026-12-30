//! 映射变更校验账号及监听资格，在持久化后发布运行快照。

use super::{Api, ApiError, auth, failure, write_guard};
use crate::role_permissions::{RolePermissions, recheck_config_write};
use axum::{
    Extension, Json,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, Method, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::{CloseMapping, NativeIngress, PortError, ServerHooks};
use tunnel_session::State;
use tunnel_storage::{self as store, Mapping};

mod activation;
mod activity;
pub(crate) mod batch;
pub(crate) mod connection_quota;
mod creation;
mod deletion;
pub(crate) mod failover;
mod header_values;
pub(crate) mod lifecycle;
mod list;
pub(super) mod plan;
pub(crate) mod quota;
pub(crate) mod relay;
mod reservations;
mod rollback;
mod validation;

pub(super) use activation::toggle;
pub(super) use activity::router as active_links;
pub use creation::VisitorGateway;
pub(super) use creation::{create_mapping, create_visitor_mapping};
pub(super) use deletion::delete_mapping;
pub(crate) use header_values::redact_fixed_header_values;
pub(super) use list::mappings;
pub(super) use list::{can_read_header_values, list_for_account};
use reservations::{recheck_reservation, reserve};

#[derive(Deserialize)]
pub(crate) struct UpdatePrecondition {
    expected_revision: Option<String>,
}

pub(super) async fn update_mapping(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    (Extension(permissions), headers): (Extension<RolePermissions>, HeaderMap),
    Path(path): Path<String>,
    Query(input): Query<UpdatePrecondition>,
    Json(mut row): Json<Mapping>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    if row.path != format!("/{path}") {
        return Err(ApiError(StatusCode::BAD_REQUEST, "映射标识不可修改"));
    }
    validation::validate(&row)?;
    let expected = input
        .expected_revision
        .as_deref()
        .map(lifecycle::parse_revision)
        .transpose()?;
    let snapshot = {
        let _guard = state.mapping_gate.read().await;
        let snapshot = find(&state, owner, &row.path).await?;
        lifecycle::check_expected_revision(&state, owner, &row.path, expected).await?;
        snapshot
    };
    if row.enabled && row != snapshot {
        prepare_registration_hook(&hooks, &state, owner, &mut row).await?;
    }
    let guard = state.mapping_gate.write().await;
    recheck_config_write(
        &permissions,
        &state,
        &headers,
        owner,
        "/api/v1/mappings/{*path}",
        &Method::PUT,
    )
    .await?;
    let previous = find(&state, owner, &row.path).await?;
    lifecycle::check_idle(&state, owner, &row.path).await?;
    lifecycle::check_expected_revision(&state, owner, &row.path, expected).await?;
    if previous != snapshot {
        return Err(ApiError(StatusCode::CONFLICT, "映射已变更，请刷新后重试"));
    }
    validate_transition(&previous, &row)?;
    if !row.enabled
        && (row.relay_protocol != previous.relay_protocol
            || row.relay_compression != previous.relay_compression
            || row.provider != previous.provider)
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
    if row.enabled && previous != row && row.provider != store::SERVER_PROVIDER {
        let pending = state
            .db
            .queue_mapping_activation(owner, &row, "update")
            .await
            .map_err(failure)?
            .ok_or(lifecycle::CONFLICT)?;
        let mut result = view(
            &state,
            &previous,
            native.listening(owner, &row.path).await,
            std::iter::empty(),
        )
        .await;
        lifecycle::merge(&mut result, Some(&pending));
        return Ok(Json(result));
    }
    let backends = if change.has_backends() {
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
    // 普通目标更新保留旧会话，停用或变更提供端及业务协议时立即撤销旧会话。
    if revokes_sessions(&previous, &row, change.has_backends()) {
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
        let change = lifecycle::load_and_wake(&state, owner, &path).await?;
        lifecycle::merge(&mut result, change.as_ref());
        if provider_changed && previous.provider != store::SERVER_PROVIDER {
            state.wake_mapping_provider(&previous.provider).await;
        }
        change.map(|change| change.version.operation_id)
    } else {
        lifecycle::attach(&state, owner, &path, &mut result).await?;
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

/// 清单预览与运行时撤销共用入口准入变更判定。
fn admission_changed(previous: &Mapping, row: &Mapping) -> bool {
    row.business_protocols != previous.business_protocols
        || row.first_data_timeout_secs != previous.first_data_timeout_secs
        || row.server_speaks_first != previous.server_speaks_first
}

fn revokes_sessions(previous: &Mapping, row: &Mapping, grouped: bool) -> bool {
    !row.enabled
        || row.provider != previous.provider
        || row.kind != previous.kind
        || admission_changed(previous, row)
        || row.proxy_protocol != previous.proxy_protocol
        || row.target_settings() != previous.target_settings()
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
    let provider_owned = row.provider == store::SERVER_PROVIDER
        || state
            .db
            .owns_native_client(owner, &row.provider)
            .await
            .map_err(failure)?;
    if !provider_owned {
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
    if row.provider == store::SERVER_PROVIDER {
        result["effective_relay_protocol"] = Value::Null;
        result["effective_relay_compression"] = Value::Null;
        result["relay_protocol_source"] = json!("provider");
        result["listening"] = json!(listening);
        return result;
    }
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
        native
            .config()
            .ok_or(ApiError(StatusCode::CONFLICT, "服务端未开启原生端口入口"))?;
        if !native.allows_port(port) {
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

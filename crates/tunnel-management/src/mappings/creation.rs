//! 新映射先保存配置和归属，提供端确认后才发布。

use super::{
    AppState, Arc, Extension, HeaderMap, Json, Mapping, NativeIngress, Permission, ServerHooks,
    State, auth, failure, lifecycle, pool_denied, prepare_registration_hook, relay, reserve, store,
    validate_port_choice, view, write_guard,
};
use crate::{
    Api, ApiError,
    role_permissions::{RolePermissions, recheck_config_write},
};
use axum::http::{Method, StatusCode};
use serde_json::json;
use std::net::SocketAddr;
use tunnel_protocol::managed_visitors::Kind;
use tunnel_storage::VisitorInput;
use uuid::Uuid;

/// 服务端部署公布的默认访问者入口。
#[derive(Clone)]
pub struct VisitorGateway(pub String);

struct Actor<'a> {
    permissions: &'a RolePermissions,
    headers: &'a HeaderMap,
    owner: &'a str,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VisitorMappingInput {
    mapping: Mapping,
    device: Uuid,
    listen: String,
    gateway_endpoint: Option<String>,
}

pub(crate) async fn create_visitor_mapping(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    Extension(permissions): Extension<RolePermissions>,
    gateway: Option<Extension<VisitorGateway>>,
    headers: HeaderMap,
    Json(input): Json<VisitorMappingInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let row = input.mapping;
    super::validation::validate(&row)?;
    let device = input.device.to_string();
    if row.port.is_some() || row.provider == device {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "请选择不同的来源客户端和目标客户端",
        ));
    }
    if !state
        .db
        .owns_native_client(owner, &device)
        .await
        .map_err(failure)?
        || !state
            .db
            .owns_native_client(owner, &row.provider)
            .await
            .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "请选择当前账号下的客户端",
        ));
    }
    let listen: SocketAddr = input.listen.parse().map_err(|_| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "来源端监听 IP 或端口格式不正确，请检查后再保存",
        )
    })?;
    if !tunnel_protocol::managed_visitors::valid_listener(listen) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "请填写可用的来源端监听 IP 和端口",
        ));
    }
    let visitor = VisitorInput {
        enabled: true,
        listen: Some(listen),
        gateway_endpoint: Some(
            input
                .gateway_endpoint
                .or_else(|| gateway.map(|Extension(value)| value.0))
                .ok_or(ApiError(StatusCode::CONFLICT, "请填写网关业务入口地址"))?,
        ),
        xtcp_retry: None,
        xtcp_fallback: None,
    };
    visitor.validate(&row.path).map_err(|_| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "网关业务入口地址格式不正确，请检查后再保存",
        )
    })?;
    let kind = Kind::from_name(&row.kind)
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "访问者映射类型无效"))?
        .transport();
    state
        .reserve_visitor_listener(&device, &row.path, listen, kind)
        .await
        .map_err(crate::operations::visitor_port_error)?;
    create(
        &state,
        &native,
        &hooks,
        Actor {
            permissions: &permissions,
            headers: &headers,
            owner,
        },
        row,
        Some((&device, &visitor)),
    )
    .await
}

pub(crate) async fn create_mapping(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Json(row): Json<Mapping>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let actor = Actor {
        permissions: &permissions,
        headers: &headers,
        owner,
    };
    create(&state, &native, &hooks, actor, row, None).await
}

async fn create(
    state: &Arc<State>,
    native: &NativeIngress,
    hooks: &ServerHooks,
    Actor {
        permissions,
        headers,
        owner,
    }: Actor<'_>,
    mut row: Mapping,
    visitor: Option<(&str, &VisitorInput)>,
) -> Api {
    super::validation::validate(&row)?;
    if !row.enabled {
        relay::validate(
            state,
            owner,
            row.relay_protocol,
            row.relay_compression,
            std::iter::once(row.provider.as_str()),
        )
        .await?;
    }
    prepare_registration_hook(hooks, state, owner, &mut row).await?;
    let _guard = state.mapping_gate.write().await;
    let template = if visitor.is_some() {
        "/api/v1/visitor-mappings"
    } else {
        "/api/v1/mappings"
    };
    recheck_config_write(permissions, state, headers, owner, template, &Method::POST).await?;
    if let Some(current) = state.db.mapping(owner, &row.path).await.map_err(failure)? {
        let change = state
            .db
            .mapping_change(owner, &row.path)
            .await
            .map_err(failure)?;
        let same_visitor = match visitor {
            Some((device, input)) => state
                .db
                .visitor_access_list(owner, &row.path)
                .await
                .map_err(failure)?
                .iter()
                .any(|entry| {
                    entry.device == device
                        && entry.enabled
                        && entry.listen == input.listen
                        && entry.gateway_endpoint == input.gateway_endpoint
                }),
            None => true,
        };
        if let Some(change) = change.as_ref().filter(|change| {
            same_visitor && change.desired == row && (change.phase.active() || current == row)
        }) {
            let mut result = view(
                state,
                &current,
                native.listening(owner, &row.path).await,
                std::iter::empty(),
            )
            .await;
            lifecycle::merge(&mut result, Some(change));
            return Ok(Json(result));
        }
        return Err(ApiError(StatusCode::CONFLICT, "映射标识已经存在"));
    }
    lifecycle::check_idle(state, owner, &row.path).await?;
    validate_port_choice(native, &row)?;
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
    let reservation = reserve(state, native, owner, &row).await?;
    let _inactive = if !row.enabled && row.port.is_some() {
        Some(
            native
                .reserve_inactive_port(owner, &row)
                .await
                .map_err(super::port_error)?,
        )
    } else {
        None
    };
    // 服务端直连只需提交本地配置和监听，无需等待设备配置回执。
    if row.provider == tunnel_storage::SERVER_PROVIDER {
        state
            .db
            .create_native_mapping(owner, &row)
            .await
            .map_err(failure)?;
        native.publish(state, owner, row.clone(), reservation).await;
        let mut result = view(
            state,
            &row,
            native.listening(owner, &row.path).await,
            std::iter::empty(),
        )
        .await;
        lifecycle::attach(state, owner, &row.path, &mut result).await?;
        return Ok(Json(result));
    }
    let secret = if row.enabled || visitor.is_some() {
        state
            .db
            .create_managed_mapping_with_visitor(owner, &row, visitor)
            .await
            .map_err(failure)?
    } else if row.port.is_some() {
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
    // 客户端首次开放同样等待提供端回执，响应中的启用状态表示当前实际入口。
    let mut current = row;
    current.enabled = false;
    let mut result = view(state, &current, false, std::iter::empty()).await;
    if let Some(secret) = secret {
        result["access_key"] = json!(secret);
        state
            .history
            .operation(owner, &current.path, "create_private", "success");
    }
    lifecycle::attach(state, owner, &current.path, &mut result).await?;
    Ok(Json(result))
}

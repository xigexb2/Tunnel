//! 按所属穿透映射管理每台设备的访问授权和监听配置。

use crate::{
    Api, ApiError, auth, failure,
    role_permissions::{RolePermissions, recheck_config_write},
    write_guard,
};
use axum::{
    Extension, Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, Method, StatusCode},
    routing::{get, put},
};
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_protocol::managed_visitors;
use tunnel_session::{State, VisitorPortError};
use tunnel_storage::{Mapping, VisitorInput};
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
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path((path, device)): Path<(String, Uuid)>,
    Json(input): Json<VisitorInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let device = device.to_string();
    input.validate(&path).map_err(failure)?;
    let reserved = if let Some(listen) = input.listen.filter(|_| input.enabled) {
        let owner = &account.username;
        let mapping = listener_mapping(&state, owner, &path).await?;
        if mapping.provider == device
            || !state
                .db
                .owns_native_client(owner, &device)
                .await
                .map_err(failure)?
        {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "请选择当前账号下与目标客户端不同的来源客户端",
            ));
        }
        let kind = managed_visitors::Kind::from_name(&mapping.kind)
            .ok_or(ApiError(StatusCode::BAD_REQUEST, "映射入口协议无效"))?;
        state
            .reserve_visitor_listener(&device, &path, listen, kind.transport())
            .await
            .map_err(visitor_port_error)?;
        Some(mapping)
    } else {
        None
    };
    let guard = Arc::clone(&state.mapping_gate).write_owned().await;
    let owner = &account.username;
    recheck_config_write(
        &permissions,
        &state,
        &headers,
        owner,
        "/api/v1/mapping-visitors/{path}/{device}",
        &Method::PUT,
    )
    .await?;
    if let Some(reserved) = reserved {
        let current = listener_mapping(&state, owner, &path).await?;
        if current.kind != reserved.kind || current.provider != reserved.provider {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "映射入口已变更，请刷新后重试",
            ));
        }
    }
    let enabled = input.enabled;
    // 持久化后立即撤销运行连接，管理端断开时也完成操作。
    let operation = tokio::spawn(async move {
        let _guard = guard;
        let owner = &account.username;
        let operation = state
            .db
            .save_visitor_access(owner, &path, &device, &input)
            .await
            .map_err(failure)?
            .ok_or(ApiError(StatusCode::NOT_FOUND, "访问者映射不存在"))?;
        if !input.enabled || input.listen.is_none() {
            state.stop_visitor_route(owner, &path, &device).await;
        }
        state
            .history
            .operation(owner, &path, "visitor_access_saved", "success");
        Ok::<_, ApiError>(operation)
    })
    .await
    .map_err(failure)??;
    Ok(Json(json!({
        "enabled": enabled,
        "operation_id": operation.operation_id,
        "revision": operation.revision.to_string(),
    })))
}

async fn listener_mapping(state: &State, owner: &str, path: &str) -> Result<Mapping, ApiError> {
    state
        .db
        .mapping(owner, path)
        .await
        .map_err(failure)?
        .filter(|mapping| mapping.port.is_none())
        .ok_or(ApiError(StatusCode::NOT_FOUND, "访问者映射不存在"))
}

pub(crate) fn visitor_port_error(error: VisitorPortError) -> ApiError {
    match error {
        VisitorPortError::Offline => {
            ApiError(StatusCode::CONFLICT, "来源客户端离线，无法检查监听端口")
        }
        VisitorPortError::Unsupported => ApiError(
            StatusCode::CONFLICT,
            "来源客户端未支持监听端口检查，请更新客户端",
        ),
        VisitorPortError::Unconfirmed => ApiError(
            StatusCode::GATEWAY_TIMEOUT,
            "来源客户端未确认监听端口，请稍后重试",
        ),
        VisitorPortError::Occupied => {
            ApiError(StatusCode::CONFLICT, "来源客户端的监听端口已被占用")
        }
        VisitorPortError::Unavailable => {
            ApiError(StatusCode::CONFLICT, "来源客户端无法绑定该地址和端口")
        }
    }
}

async fn remove(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path((path, device)): Path<(String, Uuid)>,
) -> Api {
    write_guard(&headers)?;
    let guard = Arc::clone(&state.mapping_gate).write_owned().await;
    crate::role_permissions::authorize(
        &permissions,
        &state,
        &headers,
        "/api/v1/mapping-visitors/{path}/{device}",
        &Method::DELETE,
    )
    .await?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let device = device.to_string();
    let operation = tokio::spawn(async move {
        let _guard = guard;
        let owner = &account.username;
        let operation = state
            .db
            .remove_visitor_access(owner, &path, &device)
            .await
            .map_err(failure)?
            .ok_or(ApiError(StatusCode::NOT_FOUND, "访问授权不存在"))?;
        state.stop_visitor_route(owner, &path, &device).await;
        state
            .history
            .operation(owner, &path, "revoke_visitor_grant", "success");
        Ok::<_, ApiError>(operation)
    })
    .await
    .map_err(failure)??;
    Ok(Json(json!({
        "deleted": true,
        "operation_id": operation.operation_id,
        "revision": operation.revision.to_string(),
    })))
}

//! 绑定变更持有映射写锁，提交后撤销并更新运行中的访问策略。

use super::{BINDING, group_missing};
use crate::{
    Api, ApiError, auth, failure,
    role_permissions::{self, RolePermissions},
    write_guard,
};
use axum::{
    Extension, Json,
    extract::{Path, State as AppState},
    http::{HeaderMap, Method, StatusCode},
};
use serde::Deserialize;
use serde_json::json;
use std::{collections::HashSet, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use tunnel_storage::{BindingChange, SecurityBindingSpec};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BindInput {
    bindings: Vec<SecurityBindingSpec>,
}

pub(super) async fn bind_mapping(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(input): Json<BindInput>,
) -> Api {
    write_guard(&headers)?;
    let path = format!("/{path}");
    let guard = state.mapping_gate.clone().write_owned().await;
    tokio::spawn(async move {
        let _guard = guard;
        role_permissions::authorize(&permissions, &state, &headers, BINDING, &Method::PUT).await?;
        let account = auth(&state, &headers, Permission::Configure).await?;
        let owner = &account.username;
        if state
            .db
            .mapping(owner, &path)
            .await
            .map_err(failure)?
            .is_none()
        {
            return Err(ApiError(StatusCode::NOT_FOUND, "映射不存在"));
        }
        apply_binding(&state, &native, owner, path, input.bindings).await
    })
    .await
    .map_err(failure)?
}

pub(crate) async fn bind_public(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<BindInput>,
) -> Api {
    write_guard(&headers)?;
    let guard = state.mapping_gate.clone().write_owned().await;
    tokio::spawn(async move {
        let _guard = guard;
        role_permissions::authorize(
            &permissions,
            &state,
            &headers,
            "/api/v1/public-routes/{id}/security-group",
            &Method::PUT,
        )
        .await?;
        let account = auth(&state, &headers, Permission::Configure).await?;
        let owner = &account.username;
        let route = state
            .db
            .public_route(owner, &id)
            .await
            .map_err(failure)?
            .ok_or(ApiError(StatusCode::NOT_FOUND, "公网路由不存在"))?;
        apply_binding(&state, &native, owner, route.runtime_path(), input.bindings).await
    })
    .await
    .map_err(failure)?
}

/// 在客户端资源页面维护客户端安全组关联。
pub(super) async fn bind_client(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<BindInput>,
) -> Api {
    write_guard(&headers)?;
    let guard = state.mapping_gate.clone().write_owned().await;
    tokio::spawn(async move {
        let _guard = guard;
        role_permissions::authorize(
            &permissions,
            &state,
            &headers,
            "/api/v1/clients/{id}/security-group",
            &Method::PUT,
        )
        .await?;
        let account = auth(&state, &headers, Permission::Configure).await?;
        validate_bindings(&input.bindings)?;
        let result = state
            .db
            .replace_security_client_bindings(&account.username, &id, &input.bindings)
            .await
            .map_err(failure)?;
        match result {
            BindingChange::GroupMissing => {
                Err(ApiError(StatusCode::NOT_FOUND, "客户端或安全组不存在"))
            }
            BindingChange::GroupDisabled => Err(ApiError(
                StatusCode::CONFLICT,
                "安全组已停用，请选择启用的安全组",
            )),
            BindingChange::Conflict => Err(ApiError(
                StatusCode::CONFLICT,
                "安全组绑定已变更或未确认，请刷新后重试",
            )),
            BindingChange::Applied(_) => {
                let paths = state
                    .db
                    .security_client_paths(&account.username, &id)
                    .await
                    .map_err(failure)?;
                refresh_paths(&state, &native, &account.username, &paths).await?;
                Ok(Json(json!({"client_id": id, "bindings": input.bindings})))
            }
            BindingChange::Unchanged => {
                Ok(Json(json!({"client_id": id, "bindings": input.bindings})))
            }
        }
    })
    .await
    .map_err(failure)?
}

async fn apply_binding(
    state: &State,
    native: &NativeIngress,
    owner: &str,
    path: String,
    bindings: Vec<SecurityBindingSpec>,
) -> Api {
    validate_bindings(&bindings)?;
    let result = state
        .db
        .replace_entity_security_bindings(owner, &path, &bindings)
        .await
        .map_err(failure)?;
    match result {
        BindingChange::GroupMissing => Err(group_missing()),
        BindingChange::GroupDisabled => Err(ApiError(
            StatusCode::CONFLICT,
            "安全组已停用，请选择启用的安全组",
        )),
        BindingChange::Conflict => Err(ApiError(
            StatusCode::CONFLICT,
            "安全组绑定已变更或未确认，请刷新后重试",
        )),
        BindingChange::Unchanged => Ok(Json(json!({ "path": path, "bindings": bindings }))),
        BindingChange::Applied(_) => {
            refresh_paths(state, native, owner, &[path.clone()]).await?;
            Ok(Json(json!({ "path": path, "bindings": bindings })))
        }
    }
}

fn validate_bindings(bindings: &[SecurityBindingSpec]) -> Result<(), ApiError> {
    if bindings.len() > 256 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "安全组绑定数量不能超过 256",
        ));
    }
    let mut groups = HashSet::with_capacity(bindings.len());
    let mut orders = HashSet::with_capacity(bindings.len());
    for binding in bindings {
        if !(0..=i64::from(i32::MAX)).contains(&binding.bind_order)
            || !groups.insert(binding.group_id.as_str())
            || !orders.insert(binding.bind_order)
        {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "安全组与顺序不能重复，顺序必须在 0 至 2147483647 之间",
            ));
        }
    }
    Ok(())
}

/// 重新按当前全局、客户端和路径优先级计算运行时准入策略。
pub(crate) async fn refresh_paths(
    state: &State,
    native: &NativeIngress,
    owner: &str,
    paths: &[String],
) -> Result<(), ApiError> {
    for path in paths {
        let access = state.db.route_access(owner, path).await.map_err(failure)?;
        native
            .refresh_access(state, owner, std::slice::from_ref(path), access)
            .await;
    }
    Ok(())
}

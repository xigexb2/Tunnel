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
use serde::{Deserialize, Deserializer};
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use tunnel_storage::BindingChange;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BindInput {
    #[serde(deserialize_with = "Option::deserialize")]
    group_id: Option<String>,
    #[serde(default, deserialize_with = "present_group")]
    previous_group_id: Option<Option<String>>,
    previous_group_revision: Option<String>,
    group_revision: Option<String>,
}

fn present_group<'de, D: Deserializer<'de>>(value: D) -> Result<Option<Option<String>>, D::Error> {
    // 显式 null 用于确认原来没有绑定，字段缺失表示未提供前置条件。
    Option::deserialize(value).map(Some)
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
        apply_binding(&state, &native, owner, path, input).await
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
        apply_binding(&state, &native, owner, route.runtime_path(), input).await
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
        let result = state
            .db
            .update_security_client_binding(
                &account.username,
                &id,
                input.group_id.as_deref(),
                input.previous_group_id.as_ref().map(Option::as_deref),
                input.previous_group_revision.as_deref(),
                input.group_revision.as_deref(),
            )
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
                Ok(Json(json!({"client_id": id, "group_id": input.group_id})))
            }
            BindingChange::Unchanged => {
                Ok(Json(json!({"client_id": id, "group_id": input.group_id})))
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
    input: BindInput,
) -> Api {
    let result = state
        .db
        .update_security_binding(
            owner,
            &path,
            input.group_id.as_deref(),
            input.previous_group_id.as_ref().map(Option::as_deref),
            input.previous_group_revision.as_deref(),
            input.group_revision.as_deref(),
        )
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
        BindingChange::Unchanged => Ok(Json(json!({ "group_id": input.group_id }))),
        BindingChange::Applied(_) => {
            refresh_paths(state, native, owner, &[path.clone()]).await?;
            Ok(Json(json!({ "group_id": input.group_id })))
        }
    }
}

/// 重新按当前全局、客户端和路径优先级计算运行时准入策略。
async fn refresh_paths(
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

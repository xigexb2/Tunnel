//! 管理当前账号的安全组、影响确认和入口绑定。

use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde::{Deserialize, Deserializer};
use serde_json::json;
use std::{net::IpAddr, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use tunnel_storage::{
    AccessAction, AccessPolicy, BindingChange, SecurityChange, SecurityGroupImpact,
    SecurityGroupInput, SecurityProtocol, SecurityRule,
};

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/security-groups", get(list).post(create))
        .route("/api/v1/security-groups/{id}", put(update).delete(delete))
        .route("/api/v1/security-groups/{id}/preview", get(preview))
        .route("/api/v1/security-groups/{id}/impact", get(impact))
        .route("/api/v1/security-groups/{id}/disable", post(disable))
        .route("/api/v1/security-bindings/{*path}", put(bind_mapping))
}

async fn list(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    let (groups, bindings) = tokio::try_join!(
        state.db.security_groups(&account.username),
        state.db.security_bindings(&account.username),
    )
    .map_err(failure)?;
    Ok(Json(json!({ "groups": groups, "bindings": bindings })))
}

async fn create(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<SecurityGroupInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let _guard = state.mapping_gate.write().await;
    let row = state
        .db
        .create_security_group(&account.username, input)
        .await
        .map_err(failure)?;
    Ok(Json(json!(row)))
}

async fn impact(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    let current = state
        .db
        .security_group_impact(&account.username, &id)
        .await
        .map_err(failure)?
        .ok_or_else(group_missing)?;
    Ok(Json(json!(current)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupUpdate {
    name: String,
    #[serde(default)]
    description: String,
    enabled: bool,
    previous_enabled: Option<bool>,
    default_action: AccessAction,
    #[serde(default)]
    rules: Vec<SecurityRule>,
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(update): Json<GroupUpdate>,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let previous_enabled = update.previous_enabled;
    let input = SecurityGroupInput {
        name: update.name,
        description: update.description,
        enabled: update.enabled,
        default_action: update.default_action,
        rules: update.rules,
    };
    let access = AccessPolicy::compile(&input).map_err(failure)?;
    let guard = state.mapping_gate.clone().write_owned().await;
    // 管理请求断开后继续完成已开始的持久化和运行态发布。
    tokio::spawn(async move {
        let _guard = guard;
        let owner = &account.username;
        let result = state
            .db
            .update_security_group(owner, &id, &input, previous_enabled)
            .await
            .map_err(failure)?;
        match result {
            SecurityChange::Missing => Err(group_missing()),
            SecurityChange::Conflict(current) => {
                let message = if !input.enabled && !current.paths.is_empty() {
                    "安全组仍有关联入口，请使用停用并撤权操作"
                } else {
                    "安全组状态已变更，请刷新后确认"
                };
                Ok(conflict(message, current))
            }
            SecurityChange::Applied(paths) => {
                native
                    .refresh_access(&state, owner, &paths, Some(access))
                    .await;
                Ok(Json(json!({ "updated": true })).into_response())
            }
        }
    })
    .await
    .map_err(failure)?
}

async fn delete(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let _guard = state.mapping_gate.write().await;
    match state
        .db
        .delete_security_group(&account.username, &id)
        .await
        .map_err(failure)?
    {
        SecurityChange::Missing => Err(group_missing()),
        SecurityChange::Conflict(current) => Ok(conflict(
            "安全组仍有关联入口，请更换或解除绑定后删除",
            current,
        )),
        SecurityChange::Applied(_) => Ok(Json(json!({ "deleted": true })).into_response()),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DisableInput {
    revision: String,
}

async fn disable(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<DisableInput>,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let guard = state.mapping_gate.clone().write_owned().await;
    tokio::spawn(async move {
        let _guard = guard;
        let owner = &account.username;
        match state
            .db
            .disable_security_group(owner, &id, &input.revision)
            .await
            .map_err(failure)?
        {
            SecurityChange::Missing => Err(group_missing()),
            SecurityChange::Conflict(current) => {
                Ok(conflict("安全组配置或关联入口已变更，请重新确认", current))
            }
            SecurityChange::Applied(paths) => {
                native
                    .refresh_access(&state, owner, &paths, Some(AccessPolicy::deny_all()))
                    .await;
                Ok(
                    Json(json!({ "disabled": true, "paths": paths, "revocation_requested": true }))
                        .into_response(),
                )
            }
        }
    })
    .await
    .map_err(failure)?
}

fn conflict(message: &'static str, impact: SecurityGroupImpact) -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({
            "error": message, "paths": impact.paths, "revision": impact.revision,
        })),
    )
        .into_response()
}

fn group_missing() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "安全组不存在")
}

#[derive(Deserialize)]
struct ScanAddress {
    ip: IpAddr,
    protocol: Option<SecurityProtocol>,
    local_port: Option<u16>,
}

async fn preview(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(address): Query<ScanAddress>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    if address.local_port == Some(0) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "入口端口必须为 1 至 65535",
        ));
    }
    let _guard = state.mapping_gate.read().await;
    let row = state
        .db
        .security_group(&account.username, &id)
        .await
        .map_err(failure)?
        .ok_or_else(group_missing)?;
    let policy = AccessPolicy::compile(&row.config).map_err(failure)?;
    let (action, rule) = policy.decision_for(address.ip, address.protocol, address.local_port);
    Ok(Json(json!({
        "action": action,
        "rule_index": rule,
        "matched_rule": rule.and_then(|index| row.config.rules.get(index)),
        "group_enabled": row.config.enabled,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BindInput {
    #[serde(deserialize_with = "Option::deserialize")]
    group_id: Option<String>,
    #[serde(default, deserialize_with = "present_group")]
    previous_group_id: Option<Option<String>>,
}

fn present_group<'de, D: Deserializer<'de>>(value: D) -> Result<Option<Option<String>>, D::Error> {
    // 显式 null 用于确认原来没有绑定，字段缺失表示未提供前置条件。
    Option::deserialize(value).map(Some)
}

async fn bind_mapping(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(input): Json<BindInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let path = format!("/{path}");
    let guard = state.mapping_gate.clone().write_owned().await;
    tokio::spawn(async move {
        let _guard = guard;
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
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<BindInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let guard = state.mapping_gate.clone().write_owned().await;
    tokio::spawn(async move {
        let _guard = guard;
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
        BindingChange::Applied(access) => {
            native.refresh_access(state, owner, &[path], access).await;
            Ok(Json(json!({ "group_id": input.group_id })))
        }
    }
}

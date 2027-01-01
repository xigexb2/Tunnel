//! 管理系统共享安全组、影响确认和账号资源入口绑定。

mod bindings;
mod replacement;
pub(crate) use bindings::{bind_public, refresh_paths};

use crate::{
    Api, ApiError, auth, failure,
    role_permissions::{self, RolePermissions},
    write_guard,
};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{net::IpAddr, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use tunnel_storage::{
    AccessAction, AccessPolicy, SecurityChange, SecurityGroup, SecurityGroupImpact,
    SecurityGroupInput, SecurityProtocol, SecurityRule,
};

const GROUPS: &str = "/api/v1/security-groups";
const GROUP: &str = "/api/v1/security-groups/{id}";
const DISABLE: &str = "/api/v1/security-groups/{id}/disable";
const ENABLE: &str = "/api/v1/security-groups/{id}/enable";
const REPLACE: &str = "/api/v1/security-groups/{id}/replace";
const BINDING: &str = "/api/v1/security-bindings/{*path}";
const CLIENT_BINDING: &str = "/api/v1/clients/{id}/security-group";
const ENDPOINT_BINDING: &str = "/api/v1/endpoints/{id}/security-group";
const DEFAULT_SECURITY_GROUP_ORDER: i64 = 10;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route(GROUPS, get(list).post(create))
        .route(GROUP, put(update).delete(delete))
        .route("/api/v1/security-groups/{id}/preview", get(preview))
        .route("/api/v1/security-groups/{id}/impact", get(impact))
        .route(DISABLE, post(disable))
        .route(ENABLE, post(enable))
        .route(REPLACE, post(replacement::replace))
        .route(BINDING, put(bindings::bind_mapping))
        .route(CLIENT_BINDING, put(bindings::bind_client))
        .route(ENDPOINT_BINDING, put(bindings::bind_endpoint))
}

#[derive(Serialize)]
struct GroupView {
    #[serde(flatten)]
    group: SecurityGroup,
    revision: String,
}

fn group_view(group: SecurityGroup) -> anyhow::Result<GroupView> {
    let revision = group.revision()?;
    Ok(GroupView { group, revision })
}

async fn list(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    let (groups, bindings, client_bindings, endpoint_bindings) = tokio::try_join!(
        state.db.security_groups(&account.username),
        state.db.security_bindings(&account.username),
        state.db.security_client_bindings(&account.username),
        state.db.security_endpoint_bindings(&account.username),
    )
    .map_err(failure)?;
    let groups = groups
        .into_iter()
        .map(group_view)
        .collect::<anyhow::Result<Vec<_>>>()
        .map_err(failure)?;
    Ok(Json(
        json!({ "groups": groups, "bindings": bindings, "client_bindings": client_bindings, "endpoint_bindings": endpoint_bindings }),
    ))
}

async fn create(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Json(input): Json<SecurityGroupInput>,
) -> Api {
    write_guard(&headers)?;
    let guard = state.mapping_gate.clone().write_owned().await;
    tokio::spawn(async move {
        let _guard = guard;
        role_permissions::authorize(&permissions, &state, &headers, GROUPS, &Method::POST).await?;
        let account = auth(&state, &headers, Permission::Configure).await?;
        let row = state
            .db
            .create_security_group(&account.username, input)
            .await
            .map_err(failure)?;
        // 新增全局组与修改全局组一样，需要替换正在监听的策略快照。
        if row.config.enabled && row.config.global_enabled {
            native.refresh_all_access(&state).await;
        }
        Ok(Json(json!(group_view(row).map_err(failure)?)))
    })
    .await
    .map_err(failure)?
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
    #[serde(default)]
    global_enabled: bool,
    #[serde(default = "default_security_group_order")]
    global_order: i64,
    #[serde(default)]
    global_forced: bool,
    expected_revision: Option<String>,
    previous_enabled: Option<bool>,
    default_action: AccessAction,
    #[serde(default)]
    rules: Vec<SecurityRule>,
}

fn default_security_group_order() -> i64 {
    DEFAULT_SECURITY_GROUP_ORDER
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(update): Json<GroupUpdate>,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    let expected_revision = update.expected_revision;
    let previous_enabled = update.previous_enabled;
    let input = SecurityGroupInput {
        name: update.name,
        description: update.description,
        enabled: update.enabled,
        global_enabled: update.global_enabled,
        global_order: update.global_order,
        global_forced: update.global_forced,
        default_action: update.default_action,
        rules: update.rules,
    };
    let guard = state.mapping_gate.clone().write_owned().await;
    // 管理请求断开后继续完成已开始的持久化和运行态发布。
    tokio::spawn(async move {
        let _guard = guard;
        role_permissions::authorize(&permissions, &state, &headers, GROUP, &Method::PUT).await?;
        let account = auth(&state, &headers, Permission::Configure).await?;
        let owner = &account.username;
        let result = state
            .db
            .update_security_group(
                owner,
                &id,
                &input,
                expected_revision.as_deref(),
                previous_enabled,
            )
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
            SecurityChange::Applied(_paths) => {
                native.refresh_all_access(&state).await;
                Ok(Json(json!({ "updated": true })).into_response())
            }
        }
    })
    .await
    .map_err(failure)?
}

async fn delete(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    let _guard = state.mapping_gate.write().await;
    role_permissions::authorize(&permissions, &state, &headers, GROUP, &Method::DELETE).await?;
    let account = auth(&state, &headers, Permission::Configure).await?;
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
        SecurityChange::Applied(_) => {
            native.refresh_all_access(&state).await;
            Ok(Json(json!({ "deleted": true })).into_response())
        }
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
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<DisableInput>,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    let guard = state.mapping_gate.clone().write_owned().await;
    tokio::spawn(async move {
        let _guard = guard;
        role_permissions::authorize(&permissions, &state, &headers, DISABLE, &Method::POST).await?;
        let account = auth(&state, &headers, Permission::Configure).await?;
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
                native.refresh_all_access(&state).await;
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

async fn enable(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<DisableInput>,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    let guard = state.mapping_gate.clone().write_owned().await;
    tokio::spawn(async move {
        let _guard = guard;
        role_permissions::authorize(&permissions, &state, &headers, ENABLE, &Method::POST).await?;
        let account = auth(&state, &headers, Permission::Configure).await?;
        match state
            .db
            .enable_security_group(&account.username, &id, &input.revision)
            .await
            .map_err(failure)?
        {
            SecurityChange::Missing => Err(group_missing()),
            SecurityChange::Conflict(current) => {
                Ok(conflict("安全组配置或关联入口已变更，请重新确认", current))
            }
            SecurityChange::Applied(paths) => {
                native.refresh_all_access(&state).await;
                Ok(Json(json!({ "enabled": true, "paths": paths })).into_response())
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
            "clients": impact.clients,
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

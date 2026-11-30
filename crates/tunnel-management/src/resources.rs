//! 端口资源由管理员配置，安全组及映射绑定限定当前账号。

use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::json;
use std::{net::IpAddr, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use tunnel_storage::{AccessPolicy, PortGroupInput, SecurityGroupInput, SecurityProtocol};

mod port_page;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/port-resources", get(list_ports))
        .route("/api/v1/port-resources/required", put(pool_required))
        .route("/api/v1/port-resources/groups", post(create_port_group))
        .route(
            "/api/v1/port-resources/groups/{id}",
            put(update_port_group).delete(delete_port_group),
        )
        .route(
            "/api/v1/port-resources/entries",
            get(port_page::list)
                .post(add_ports)
                .patch(update_ports)
                .delete(delete_ports),
        )
        .route("/api/v1/port-resources/available", get(available_ports))
        .route(
            "/api/v1/security-groups",
            get(list_security_groups).post(create_security_group),
        )
        .route(
            "/api/v1/security-groups/{id}",
            put(update_security_group).delete(delete_security_group),
        )
        .route("/api/v1/security-groups/{id}/preview", get(preview))
        .route(
            "/api/v1/security-bindings/{*path}",
            put(bind_security_group),
        )
}

async fn list_ports(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.read().await;
    let (groups, entries, required, providers) = tokio::try_join!(
        state.db.port_groups(),
        state.db.port_pool_entries(),
        state.db.port_pool_required(),
        state.db.port_providers(),
    )
    .map_err(failure)?;
    Ok(Json(
        json!({ "groups": groups, "entries": entries, "required": required, "providers": providers }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequiredInput {
    required: bool,
}

async fn pool_required(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Json(input): Json<RequiredInput>,
) -> Api {
    write_guard(&headers)?;
    auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.write().await;
    state
        .db
        .set_port_pool_required(input.required)
        .await
        .map_err(failure)?;
    native.reconcile_ports(&state).await.map_err(failure)?;
    Ok(Json(json!({ "required": input.required })))
}

async fn create_port_group(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<PortGroupInput>,
) -> Api {
    write_guard(&headers)?;
    auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.write().await;
    let row = state.db.create_port_group(input).await.map_err(failure)?;
    Ok(Json(json!(row)))
}

async fn update_port_group(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<PortGroupInput>,
) -> Api {
    write_guard(&headers)?;
    auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.write().await;
    if !state
        .db
        .update_port_group(&id, input)
        .await
        .map_err(failure)?
    {
        return Err(not_found("端口组不存在"));
    }
    native.reconcile_ports(&state).await.map_err(failure)?;
    Ok(Json(json!({ "updated": true })))
}

async fn delete_port_group(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    write_guard(&headers)?;
    auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.write().await;
    if !state.db.delete_port_group(&id).await.map_err(failure)? {
        return Err(not_found("端口组不存在"));
    }
    native.reconcile_ports(&state).await.map_err(failure)?;
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PortBatchAdd {
    group_id: String,
    ports: Vec<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PortBatchUpdate {
    group_id: Option<String>,
    enabled: Option<bool>,
    ports: Vec<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PortBatchDelete {
    ports: Vec<u16>,
}

async fn add_ports(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Json(input): Json<PortBatchAdd>,
) -> Api {
    write_guard(&headers)?;
    auth(&state, &headers, Permission::Accounts).await?;
    let config = native
        .config()
        .ok_or(ApiError(StatusCode::CONFLICT, "服务端未开启原生端口入口"))?;
    if !input.ports.iter().all(|port| config.allows_port(*port)) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "部分端口不在服务端允许范围内",
        ));
    }
    let _guard = state.mapping_gate.write().await;
    state
        .db
        .add_port_pool(&input.group_id, &input.ports)
        .await
        .map_err(failure)?;
    native.reconcile_ports(&state).await.map_err(failure)?;
    Ok(Json(json!({ "count": input.ports.len() })))
}

async fn update_ports(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Json(input): Json<PortBatchUpdate>,
) -> Api {
    write_guard(&headers)?;
    auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.write().await;
    state
        .db
        .update_port_pool(&input.ports, input.group_id.as_deref(), input.enabled)
        .await
        .map_err(failure)?;
    native.reconcile_ports(&state).await.map_err(failure)?;
    Ok(Json(json!({ "count": input.ports.len() })))
}

async fn delete_ports(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<PortBatchDelete>,
) -> Api {
    write_guard(&headers)?;
    auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.write().await;
    state
        .db
        .delete_port_pool(&input.ports)
        .await
        .map_err(failure)?;
    Ok(Json(json!({ "count": input.ports.len() })))
}

#[derive(Deserialize)]
struct PortQuery {
    provider: String,
    kind: String,
    #[serde(default)]
    include_policy: bool,
}

async fn available_ports(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Query(query): Query<PortQuery>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    if !state
        .db
        .owns_provider(&account.username, &query.provider)
        .await
        .map_err(failure)?
    {
        return Err(not_found("提供端不存在"));
    }
    let ports = match native.config() {
        Some(config) => state
            .db
            .available_ports(&account.username, &query.provider, &query.kind)
            .await
            .map_err(failure)?
            .into_iter()
            .filter(|row| config.allows_port(row.port))
            .collect(),
        None => Vec::new(),
    };
    if query.include_policy {
        let required = state.db.port_pool_required().await.map_err(failure)?;
        return Ok(Json(json!({ "ports": ports, "required": required })));
    }
    Ok(Json(json!(ports)))
}

async fn list_security_groups(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    let (groups, bindings) = tokio::try_join!(
        state.db.security_groups(&account.username),
        state.db.security_bindings(&account.username),
    )
    .map_err(failure)?;
    Ok(Json(json!({ "groups": groups, "bindings": bindings })))
}

async fn create_security_group(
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

async fn update_security_group(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<SecurityGroupInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let access = AccessPolicy::compile(&input).map_err(failure)?;
    let guard = state.mapping_gate.clone().write_owned().await;
    // HTTP 请求断开后仍需完成已经开始的持久化和运行态发布。
    tokio::spawn(async move {
        let _guard = guard;
        let owner = &account.username;
        let paths = state
            .db
            .security_group_routes(owner, &id)
            .await
            .map_err(failure)?;
        if !state
            .db
            .update_security_group(owner, &id, &input)
            .await
            .map_err(failure)?
        {
            return Err(not_found("安全组不存在"));
        }
        native
            .refresh_access(&state, owner, &paths, Some(access))
            .await;
        Ok(Json(json!({ "updated": true })))
    })
    .await
    .map_err(failure)?
}

async fn delete_security_group(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let guard = state.mapping_gate.clone().write_owned().await;
    tokio::spawn(async move {
        let _guard = guard;
        let owner = &account.username;
        let paths = state
            .db
            .security_group_routes(owner, &id)
            .await
            .map_err(failure)?;
        if !state
            .db
            .delete_security_group(owner, &id)
            .await
            .map_err(failure)?
        {
            return Err(not_found("安全组不存在"));
        }
        native.refresh_access(&state, owner, &paths, None).await;
        Ok(Json(json!({ "deleted": true })))
    })
    .await
    .map_err(failure)?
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
        .ok_or_else(|| not_found("安全组不存在"))?;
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
struct BindInput {
    group_id: Option<String>,
}

async fn bind_security_group(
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
            return Err(not_found("映射不存在"));
        }
        let access = if let Some(id) = input.group_id.as_deref() {
            let group = state
                .db
                .security_group(owner, id)
                .await
                .map_err(failure)?
                .ok_or_else(|| not_found("安全组不存在"))?;
            Some(AccessPolicy::compile(&group.config).map_err(failure)?)
        } else {
            None
        };
        state
            .db
            .update_security_binding(owner, &path, input.group_id.as_deref())
            .await
            .map_err(failure)?;
        native.refresh_access(&state, owner, &[path], access).await;
        Ok(Json(json!({ "group_id": input.group_id })))
    })
    .await
    .map_err(failure)?
}

fn not_found(message: &'static str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, message)
}

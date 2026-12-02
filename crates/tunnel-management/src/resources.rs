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
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use tunnel_storage::{PortGroupDeletion, PortGroupInput};

mod port_page;
pub(super) mod security;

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
        .merge(security::router())
}

fn not_found(message: &'static str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, message)
}

fn allowed_ranges(native: &NativeIngress) -> Vec<(u16, u16)> {
    native
        .config()
        .map(|config| {
            config
                .ports
                .iter()
                .map(|range| (*range.start(), *range.end()))
                .collect()
        })
        .unwrap_or_default()
}

async fn list_ports(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
) -> Api {
    auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.read().await;
    let (groups, entries, required, providers) = tokio::try_join!(
        state.db.port_groups(),
        state.db.port_pool_entries(),
        state.db.port_pool_required(),
        state.db.port_providers(),
    )
    .map_err(failure)?;
    Ok(Json(json!({
        "groups": groups, "entries": entries, "required": required, "providers": providers,
        "allowed_ranges": allowed_ranges(&native),
    })))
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
    match state.db.delete_port_group(&id).await.map_err(failure)? {
        PortGroupDeletion::Deleted => {}
        PortGroupDeletion::NotFound => return Err(not_found("端口组不存在")),
        PortGroupDeletion::InUse => {
            return Err(ApiError(StatusCode::CONFLICT, "请先移走或删除该组内的端口"));
        }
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

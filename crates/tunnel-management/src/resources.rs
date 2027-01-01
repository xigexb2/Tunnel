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
use std::{net::SocketAddr, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_gateway::{ListenerProbe, NativeIngress, PublicEndpoints};
use tunnel_protocol::Kind;
use tunnel_session::State;
use tunnel_storage::{PortGroupDeletion, PortGroupInput, PortPoolFilter};

mod port_page;
pub(crate) mod port_probe;
pub(super) mod security;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/port-resources", get(list_ports))
        .route("/api/v1/port-resources/groups", post(create_port_group))
        .route(
            "/api/v1/port-resources/groups/{id}",
            put(update_port_group).delete(delete_port_group),
        )
        .route(
            "/api/v1/port-resources/entries/{port}/test",
            get(port_page::test_port),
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
    Extension(endpoints): Extension<PublicEndpoints>,
    Extension(monitor): Extension<port_probe::PortPoolProbe>,
    headers: HeaderMap,
) -> Api {
    auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.read().await;
    let (groups, page, providers) = tokio::try_join!(
        state.db.port_groups(),
        state.db.port_pool_page(
            1,
            100,
            PortPoolFilter {
                group_id: "",
                endpoint_id: "",
                port: "",
                keyword: "",
                status: "",
                occupation: "",
            },
        ),
        state.db.port_providers(),
    )
    .map_err(failure)?;
    let (_, total, entries) = page;
    let entries = monitor
        .checks(&native, &endpoints, entries)
        .await
        .map_err(failure)?;
    Ok(Json(json!({
        "groups": groups, "entries": entries, "page": 1, "page_size": 100, "total": total,
        "required": true, "providers": providers,
        "probe_interval_seconds": port_probe::INTERVAL_SECONDS,
        "allowed_ranges": allowed_ranges(&native),
    })))
}

async fn create_port_group(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<PortGroupInput>,
) -> Api {
    write_guard(&headers)?;
    let _guard = state.mapping_gate.write().await;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let row = state.db.create_port_group(input).await.map_err(failure)?;
    state
        .history
        .operation(&account.username, &row.id, "create", "port_group");
    Ok(Json(json!(row)))
}

async fn update_port_group(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Extension(endpoints): Extension<PublicEndpoints>,
    Path(id): Path<String>,
    Json(input): Json<PortGroupInput>,
) -> Api {
    write_guard(&headers)?;
    let guard = Arc::clone(&state.mapping_gate).write_owned().await;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let audit_owner = account.username.clone();
    // 请求断开后仍需完成对已失去端口授权的监听和连接的撤销。
    tokio::spawn(async move {
        let _guard = guard;
        if !state
            .db
            .update_port_group(&id, input)
            .await
            .map_err(failure)?
        {
            return Err(not_found("端口组不存在"));
        }
        state
            .history
            .operation(&audit_owner, &id, "update", "port_group");
        native.reconcile_ports(&state).await.map_err(failure)?;
        endpoints.invalidate_socket_ports();
        super::public_ingress::web_ports::revoke_unpermitted(&state, &endpoints, Some(&id), &[])
            .await
            .map_err(failure)?;
        Ok(Json(json!({ "updated": true })))
    })
    .await
    .map_err(failure)?
}

async fn delete_port_group(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    write_guard(&headers)?;
    let _guard = state.mapping_gate.write().await;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    match state.db.delete_port_group(&id).await.map_err(failure)? {
        PortGroupDeletion::Deleted => {}
        PortGroupDeletion::NotFound => return Err(not_found("端口组不存在")),
        PortGroupDeletion::InUse => {
            return Err(ApiError(StatusCode::CONFLICT, "请先移走或删除该组内的端口"));
        }
    }
    state
        .history
        .operation(&account.username, &id, "delete", "port_group");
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
    Extension(monitor): Extension<port_probe::PortPoolProbe>,
    headers: HeaderMap,
    Json(input): Json<PortBatchAdd>,
) -> Api {
    write_guard(&headers)?;
    if input.ports.contains(&0) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "端口须为 1–65535"));
    }
    let guard = Arc::clone(&state.mapping_gate).write_owned().await;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let audit_owner = account.username.clone();
    tokio::spawn(async move {
        let _guard = guard;
        // 登记前清除旧记录的探测结果，防止同一端口号沿用上次登记的占用状态。
        monitor.invalidate(&input.ports).await;
        state
            .db
            .add_port_pool(&input.group_id, &input.ports)
            .await
            .map_err(failure)?;
        state
            .history
            .operation(&audit_owner, &input.group_id, "add_ports", "port_resource");
        native.reconcile_ports(&state).await.map_err(failure)?;
        Ok(Json(json!({ "count": input.ports.len() })))
    })
    .await
    .map_err(failure)?
}

async fn update_ports(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Extension(endpoints): Extension<PublicEndpoints>,
    Json(input): Json<PortBatchUpdate>,
) -> Api {
    write_guard(&headers)?;
    let guard = Arc::clone(&state.mapping_gate).write_owned().await;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let audit_owner = account.username.clone();
    tokio::spawn(async move {
        let _guard = guard;
        state
            .db
            .update_port_pool(&input.ports, input.group_id.as_deref(), input.enabled)
            .await
            .map_err(failure)?;
        state
            .history
            .operation(&audit_owner, "port_pool", "update_ports", "port_resource");
        endpoints.invalidate_socket_ports();
        native.reconcile_ports(&state).await.map_err(failure)?;
        super::public_ingress::web_ports::revoke_unpermitted(
            &state,
            &endpoints,
            None,
            &input.ports,
        )
        .await
        .map_err(failure)?;
        Ok(Json(json!({ "count": input.ports.len() })))
    })
    .await
    .map_err(failure)?
}

async fn delete_ports(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Extension(endpoints): Extension<PublicEndpoints>,
    Json(input): Json<PortBatchDelete>,
) -> Api {
    write_guard(&headers)?;
    let guard = Arc::clone(&state.mapping_gate).write_owned().await;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let audit_owner = account.username.clone();
    tokio::spawn(async move {
        let _guard = guard;
        state
            .db
            .delete_port_pool(&input.ports)
            .await
            .map_err(failure)?;
        state
            .history
            .operation(&audit_owner, "port_pool", "delete_ports", "port_resource");
        endpoints.invalidate_socket_ports();
        native.reconcile_ports(&state).await.map_err(failure)?;
        Ok(Json(json!({ "count": input.ports.len() })))
    })
    .await
    .map_err(failure)?
}

#[derive(Deserialize)]
struct PortQuery {
    provider: String,
    kind: String,
    endpoint_id: Option<String>,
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
    if query.provider != tunnel_storage::SERVER_PROVIDER
        && !state
            .db
            .owns_client(&account.username, &query.provider)
            .await
            .map_err(failure)?
    {
        return Err(not_found("提供端不存在"));
    }
    let mut ports = Vec::new();
    let sockets = ListenerProbe::default();
    let compat = native.compat_port_occupation();
    if let Some(config) = native.config() {
        let kind = match query.kind.as_str() {
            "tcp" => Kind::Tcp,
            "udp" => Kind::Udp,
            _ => return Err(ApiError(StatusCode::BAD_REQUEST, "端口协议无效")),
        };
        let candidates = state
            .db
            .available_ports(
                &account.username,
                &query.provider,
                &query.kind,
                query.endpoint_id.as_deref(),
            )
            .await
            .map_err(failure)?;
        let configured = state
            .db
            .native_mapping_ports(&query.kind)
            .await
            .map_err(failure)?;
        let _probe = port_probe::PROBE_GATE.lock().await;
        for (index, row) in candidates.into_iter().enumerate() {
            if index != 0 && index % 128 == 0 {
                tokio::task::yield_now().await;
            }
            if !configured.contains(&row.port)
                && native.allows_port(row.port)
                && !compat.get(&row.port).is_some_and(|&(tcp, udp)| match kind {
                    Kind::Tcp => tcp,
                    Kind::Udp => udp,
                })
                && port_probe::bind_available(&sockets, kind, SocketAddr::new(config.ip, row.port))
                    .map_err(failure)?
            {
                ports.push(row);
            }
        }
    }
    if query.include_policy {
        return Ok(Json(json!({ "ports": ports, "required": true })));
    }
    Ok(Json(json!(ports)))
}

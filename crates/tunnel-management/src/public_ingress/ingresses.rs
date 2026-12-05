//! 路由入口与 URL 路径按账号归属写入，并复用公网监听和路由撤销机制。

use super::{conflict, not_found};
use crate::{
    Api, ApiError, auth, failure,
    resources::port_probe::{PROBE_GATE, bind_available},
    write_guard,
};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, put},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::{ListenerProbe, PublicEndpoints};
use tunnel_protocol::Kind;
use tunnel_session::State;
use tunnel_storage::{PublicKind, RouteIngress};
use uuid::Uuid;

mod paths;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/route-ingresses", get(list).post(create))
        .route("/api/v1/route-ingresses/ports", get(ports))
        .route("/api/v1/route-ingresses/{id}", put(update).delete(remove))
        .route(
            "/api/v1/route-ingresses/{id}/paths",
            get(paths::paths).post(paths::create_path),
        )
        .route(
            "/api/v1/route-ingresses/{id}/paths/{path_id}",
            put(paths::update_path).delete(paths::remove_path),
        )
}

#[derive(Deserialize)]
struct IngressInput {
    label: String,
    host: String,
    kind: PublicKind,
    port: u16,
    revision: Option<i64>,
}

#[derive(Deserialize)]
struct Revision {
    revision: i64,
}

async fn ingress(state: &State, owner: &str, id: Uuid) -> Result<RouteIngress, ApiError> {
    state
        .db
        .route_ingress(owner, id)
        .await
        .map_err(failure)?
        .ok_or_else(|| not_found("路由穿透入口不存在"))
}

async fn normalize_ingress(
    state: &State,
    owner: &str,
    endpoints: &PublicEndpoints,
    input: IngressInput,
) -> Result<RouteIngress, ApiError> {
    let row = RouteIngress::normalized(input.label, &input.host, input.kind, input.port)
        .map_err(failure)?;
    if endpoints
        .socket_endpoint(row.kind)
        .is_none_or(|address| address.port() != row.port)
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "请选择已配置的 WS/WSS 业务监听端口",
        ));
    }
    ensure_owned_domain(state, owner, &row.host, row.kind).await?;
    if !state
        .db
        .public_socket_port_available_to(owner, row.port)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "请先在端口资源中登记并启用业务监听端口",
        ));
    }
    Ok(row)
}

async fn ensure_owned_domain(
    state: &State,
    owner: &str,
    host: &str,
    kind: PublicKind,
) -> Result<(), ApiError> {
    let domain = state
        .db
        .public_domain(host)
        .await
        .map_err(failure)?
        .filter(|domain| domain.owner == owner)
        .ok_or(ApiError(
            StatusCode::FORBIDDEN,
            "请选择当前账号下已登记的域名",
        ))?;
    if kind == PublicKind::Wss
        && domain
            .certificate
            .is_none_or(|certificate| certificate.expires_at <= tunnel_pki::now())
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "请为 WSS 域名上传有效业务证书",
        ));
    }
    Ok(())
}

async fn ports(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    headers: HeaderMap,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    let _probe = PROBE_GATE.lock().await;
    let mut available = [Vec::new(), Vec::new()];
    let sockets = ListenerProbe::default();
    for (kind, ports) in [PublicKind::Ws, PublicKind::Wss]
        .into_iter()
        .zip(&mut available)
    {
        if let Some(address) = endpoints.socket_endpoint(kind)
            && (endpoints.listens(kind)
                || bind_available(&sockets, Kind::Tcp, address).map_err(failure)?)
            && state
                .db
                .public_socket_port_available_to(&account.username, address.port())
                .await
                .map_err(failure)?
        {
            ports.push(address.port());
        }
    }
    Ok(Json(json!({"ws":available[0],"wss":available[1]})))
}

async fn list(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    Ok(Json(json!(
        state
            .db
            .route_ingresses(&account.username)
            .await
            .map_err(failure)?
    )))
}

async fn create(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    headers: HeaderMap,
    Json(input): Json<IngressInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let _guard = state.mapping_gate.write().await;
    let row = normalize_ingress(&state, &account.username, &endpoints, input).await?;
    let _reservation = endpoints
        .reserve(row.kind, true)
        .await
        .map_err(super::configuration::listen_error)?;
    state
        .db
        .create_route_ingress(&account.username, &row)
        .await
        .map_err(failure)?;
    Ok(Json(json!(row)))
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<IngressInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let _guard = state.mapping_gate.write().await;
    let before = ingress(&state, &account.username, id).await?;
    if Some(before.revision) != input.revision {
        return Err(conflict());
    }
    let mut row = normalize_ingress(&state, &account.username, &endpoints, input).await?;
    row.id.clone_from(&before.id);
    row.revision = before.revision.checked_add(1).ok_or_else(conflict)?;
    if !state
        .db
        .update_route_ingress(&account.username, &before, &row)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "存在 URL 路径的入口只允许修改名称",
        ));
    }
    Ok(Json(json!(row)))
}

async fn remove(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(input): Query<Revision>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let _guard = state.mapping_gate.write().await;
    ingress(&state, &account.username, id).await?;
    if !state
        .db
        .delete_route_ingress(&account.username, id, input.revision)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "入口已变更或仍包含 URL 路径",
        ));
    }
    Ok(Json(json!({"deleted":true})))
}

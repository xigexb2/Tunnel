//! 路由入口与 URL 路径按账号归属写入，并复用公网监听和路由撤销机制。

use super::{configuration, conflict, not_found, web_ports};
use crate::{
    Api, ApiError, auth, failure,
    role_permissions::{RolePermissions, recheck_config_write},
    write_guard,
};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, Method, StatusCode},
    routing::{get, put},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::{NativeIngress, PublicEndpoints};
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
    native: &NativeIngress,
    input: IngressInput,
) -> Result<RouteIngress, ApiError> {
    let row = RouteIngress::normalized(input.label, &input.host, input.kind, input.port)
        .map_err(failure)?;
    if !native.allows_port(row.port) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "请选择非服务端专用端口"));
    }
    if native.compat_port_occupied(row.port, Kind::Tcp) {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "该端口已由其他 TCP 映射使用",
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
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    headers: HeaderMap,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let ports: Vec<_> =
        web_ports::candidates(&state, &native, &endpoints, &account.username, false)
            .await?
            .into_iter()
            .map(|item| item.port)
            .collect();
    Ok(Json(json!({"ws":ports,"wss":ports})))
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
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Json(input): Json<IngressInput>,
) -> Api {
    write_guard(&headers)?;
    let _guard = state.mapping_gate.write().await;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let row = normalize_ingress(&state, &account.username, &native, input).await?;
    // 入口只定义域名与协议。第一条路径启用后再绑定端口。
    state
        .db
        .create_route_ingress(&account.username, &row)
        .await
        .map_err(configuration::write_error)?;
    Ok(Json(json!(row)))
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<IngressInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let guard = state.mapping_gate.clone().write_owned().await;
    recheck_config_write(
        &permissions,
        &state,
        &headers,
        owner,
        "/api/v1/route-ingresses/{id}",
        &Method::PUT,
    )
    .await?;
    let before = ingress(&state, owner, id).await?;
    if Some(before.revision) != input.revision {
        return Err(conflict());
    }
    let mut row = normalize_ingress(&state, owner, &native, input).await?;
    row.id.clone_from(&before.id);
    row.revision = before.revision.checked_add(1).ok_or_else(conflict)?;
    // 同一入口的路径共享一个监听。先占用候选端口，事务失败时预留随作用域释放。
    let mut reservation = None;
    if before.port != row.port {
        let paths = state
            .db
            .route_ingress_paths(owner, id)
            .await
            .map_err(failure)?;
        if let Some(mut path) = paths.into_iter().find(|path| path.config.enabled) {
            path.config.port = Some(row.port);
            reservation = Some(
                endpoints
                    .reserve_route(&path.config)
                    .map_err(configuration::listen_error)?,
            );
        }
    }
    configuration::complete(async move {
        let _guard = guard;
        let owner = &account.username;
        let changes = state
            .db
            .update_route_ingress(owner, &before, &row)
            .await
            .map_err(configuration::write_error)?
            .ok_or(ApiError(
                StatusCode::CONFLICT,
                "入口已变更或仍有路径，含路径时仅可修改名称和端口",
            ))?;
        if let Some(reservation) = reservation {
            reservation.activate();
        }
        for change in &changes {
            let route = &change.route;
            endpoints.invalidate_health(&route.id);
            state.stop_route(owner, &route.runtime_path()).await;
        }
        let release = if changes.iter().any(|change| change.route.config.enabled) {
            endpoints.close_unused(&state.db).await
        } else {
            Ok(())
        };
        for change in &changes {
            configuration::finish(&state, &endpoints, change).await;
        }
        release.map_err(configuration::release_error)?;
        Ok(Json(json!(row)))
    })
    .await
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

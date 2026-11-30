//! 公网域名授权、业务路由配置与实时状态

use super::{Api, ApiError, auth, failure, hash, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::HashSet, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_gateway::{HealthSnapshot, PublicEndpoints};
use tunnel_session::State;
use tunnel_storage::{PublicRoute, PublicRouteConfig};

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/public-domains", get(domains).post(create_domain))
        .route(
            "/api/v1/public-domains/{host}",
            axum::routing::delete(delete_domain),
        )
        .route("/api/v1/public-routes", get(routes).post(create_route))
        .route(
            "/api/v1/public-routes/{id}",
            axum::routing::put(update_route).delete(delete_route),
        )
        .route(
            "/api/v1/public-routes/{id}/security-group",
            axum::routing::put(bind_security_group),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainInput {
    host: String,
    owner: Option<String>,
}

async fn domains(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let owner = (account.role != "admin").then_some(account.username.as_str());
    Ok(Json(json!(
        state.db.public_domains(owner).await.map_err(failure)?
    )))
}

async fn create_domain(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<DomainInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    let owner = input.owner.as_deref().unwrap_or(&account.username);
    let _guard = state.mapping_gate.write().await;
    Ok(Json(json!(
        state
            .db
            .create_public_domain(&input.host, owner)
            .await
            .map_err(failure)?
    )))
}

async fn delete_domain(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(host): Path<String>,
) -> Api {
    write_guard(&headers)?;
    auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.write().await;
    if !state
        .db
        .delete_public_domain(&host)
        .await
        .map_err(failure)?
    {
        return Err(not_found("域名不存在"));
    }
    Ok(Json(json!({"deleted": true})))
}

async fn routes(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    headers: HeaderMap,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let owner = &account.username;
    let routes = state.db.public_routes(owner).await.map_err(failure)?;
    let metrics: std::collections::HashMap<_, _> =
        state.route_metrics(owner).await.into_iter().collect();
    let bindings: std::collections::HashMap<_, _> = state
        .db
        .security_bindings(owner)
        .await
        .map_err(failure)?
        .into_iter()
        .map(|binding| (binding.path, binding.group_id))
        .collect();
    let online: HashSet<_> = {
        let controls = state.controls.lock().await;
        routes
            .iter()
            .flat_map(|route| route.config.members())
            .map(|(provider, _)| provider)
            .filter(|provider| controls.contains_key(*provider))
            .map(str::to_owned)
            .collect()
    };
    let rows: Vec<_> = routes
        .into_iter()
        .map(|route| {
            let path = route.runtime_path();
            let stats = metrics.get(&path);
            let listening = route.config.enabled && endpoints.listens(route.config.kind);
            let members: Vec<_> = route
                .config
                .members()
                .zip(endpoints.member_health(&route))
                .map(|((provider, target), health)| {
                    json!({
                        "provider": provider, "target": target, "online": online.contains(provider),
                        "health": health_json(health),
                    })
                })
                .collect();
            json!({
                "route": route, "listening": listening, "security_group_id": bindings.get(&path),
                "health": health_json(endpoints.health(&route)), "members": members,
                "metrics": {
                    "active": stats.map_or(0, |row| row.active),
                    "established": stats.map_or(0, |row| row.established).to_string(),
                    "failed": stats.map_or(0, |row| row.failed).to_string(),
                    "upload": stats.map_or(0, |row| row.bytes_up).to_string(),
                    "download": stats.map_or(0, |row| row.bytes_down).to_string()
                }
            })
        })
        .collect();
    Ok(Json(json!({
        "routes": rows,
        "endpoints": {"http": endpoints.http, "https": endpoints.https, "tcpmux": endpoints.tcpmux,
            "https_terminate": endpoints.https_terminate}
    })))
}

fn health_json(health: HealthSnapshot) -> Value {
    json!({
        "status": health.status,
        "checked_at_ms": health.checked_at_ms,
        "consecutive_failures": health.consecutive_failures,
        "reason": health.reason,
        "http_status": health.http_status
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteInput {
    config: PublicRouteConfig,
    password: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteUpdate {
    config: PublicRouteConfig,
    password: Option<String>,
    revision: i64,
}

// 同一个用户的短期哈希请求使用有限席位，避免管理入口排队膨胀
static HASH_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

async fn password_hash(password: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(password) = password else {
        return Ok(None);
    };
    let slot = HASH_SLOTS.try_acquire().map_err(|_| {
        ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "密码校验暂时繁忙，请稍后重试",
        )
    })?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        hash(&password)
    })
    .await
    .map_err(failure)?
    .map(Some)
    .map_err(failure)
}

async fn create_route(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<RouteInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let password = password_hash(input.password).await?;
    let _guard = state.mapping_gate.write().await;
    let route = state
        .db
        .create_public_route(&account.username, input.config, password)
        .await
        .map_err(failure)?;
    Ok(Json(json!(route)))
}

async fn update_route(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<RouteUpdate>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let old = owned_route(&state, owner, &id).await?;
    if old.revision != input.revision {
        return Err(conflict());
    }
    let password = password_hash(input.password).await?;
    let password = match (&input.config.username, password) {
        (Some(username), None) if Some(username) == old.config.username.as_ref() => {
            old.password_hash.clone()
        }
        (_, hash) => hash,
    };
    let _guard = state.mapping_gate.write().await;
    let updated = state
        .db
        .update_public_route(owner, &id, input.revision, input.config, password)
        .await
        .map_err(failure)?
        .ok_or_else(conflict)?;
    endpoints.invalidate_health(&id);
    if requires_revocation(&old, &updated) {
        state.stop_route(owner, &updated.runtime_path()).await;
    }
    Ok(Json(json!(updated)))
}

fn requires_revocation(previous: &PublicRoute, current: &PublicRoute) -> bool {
    let (before, after) = (&previous.config, &current.config);
    // 标识、权限或成员改变时撤销存量流。单目标地址和改写头更新允许旧连接排空。
    !after.enabled
        || before.host != after.host
        || before.kind != after.kind
        || before.path != after.path
        || before.username != after.username
        || before.route_user != after.route_user
        || before.backends != after.backends
        || (!after.backends.is_empty()
            && (before.provider != after.provider || before.target != after.target))
        || before.force_https != after.force_https
        || before.connect_passthrough != after.connect_passthrough
        || before.proxy_protocol != after.proxy_protocol
        || previous.password_hash != current.password_hash
}

async fn delete_route(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let _guard = state.mapping_gate.write().await;
    let route = owned_route(&state, owner, &id).await?;
    if !state
        .db
        .delete_public_route(&route)
        .await
        .map_err(failure)?
    {
        return Err(not_found("公网路由不存在"));
    }
    endpoints.invalidate_health(&id);
    state.forget_route(owner, &route.runtime_path()).await;
    Ok(Json(json!({"deleted": true})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecurityInput {
    group_id: Option<String>,
}

async fn bind_security_group(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<SecurityInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let _guard = state.mapping_gate.write().await;
    let route = owned_route(&state, owner, &id).await?;
    if let Some(id) = input.group_id.as_deref()
        && state
            .db
            .security_group(owner, id)
            .await
            .map_err(failure)?
            .is_none()
    {
        return Err(not_found("安全组不存在"));
    }
    let path = route.runtime_path();
    state
        .db
        .update_security_binding(owner, &path, input.group_id.as_deref())
        .await
        .map_err(failure)?;
    state.stop_route(owner, &path).await;
    Ok(Json(json!({"group_id": input.group_id})))
}

async fn owned_route(state: &State, owner: &str, id: &str) -> Result<PublicRoute, ApiError> {
    state
        .db
        .public_route(owner, id)
        .await
        .map_err(failure)?
        .ok_or_else(|| not_found("公网路由不存在"))
}

fn conflict() -> ApiError {
    ApiError(
        StatusCode::CONFLICT,
        "路由已变更或提供端不可用，请刷新后重试",
    )
}

fn not_found(message: &'static str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, message)
}

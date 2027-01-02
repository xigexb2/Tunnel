//! 公网域名授权、业务路由配置与实时状态

use super::{Api, ApiError, auth, failure, hash, mappings::relay, write_guard};
use crate::role_permissions::{RolePermissions, recheck_config_write};
use axum::{
    Extension, Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, Method, StatusCode},
    routing::get,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::{CloseMapping, HookRoute, PublicEndpoints, ServerHooks};
use tunnel_session::State;
use tunnel_storage::{PublicRoute, PublicRouteConfig};

fn endpoint_scope(config: &PublicRouteConfig) -> Vec<String> {
    if config.ingress_endpoints.is_empty() {
        config.ingress_endpoint.iter().cloned().collect()
    } else {
        config.ingress_endpoints.clone()
    }
}

fn uses_endpoint_ingress(config: &PublicRouteConfig) -> bool {
    !endpoint_scope(config).is_empty()
}

mod certificate_resources;
pub(crate) mod configuration;
mod domains;
pub(super) use domains::registered_domain;
mod ingresses;
mod status;
pub(super) mod web_ports;
use configuration::{register_route, require_listener_port};
use status::routes;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .merge(ingresses::router())
        .merge(domains::router())
        .merge(certificate_resources::router())
        .route("/api/v1/public-routes", get(routes).post(create_route))
        .route("/api/v1/public-routes/ports", get(web_ports::available))
        .route(
            "/api/v1/public-routes/{id}",
            axum::routing::put(update_route).delete(delete_route),
        )
        .route(
            "/api/v1/public-routes/{id}/security-group",
            axum::routing::put(super::resources::security::bind_public),
        )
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
    Extension(endpoints): Extension<PublicEndpoints>,
    Extension(native): Extension<Arc<tunnel_gateway::NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Json(mut input): Json<RouteInput>,
) -> Api {
    write_guard(&headers)?;
    reject_grouped_config(&input.config)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    require_listener_port(&input.config)?;
    let password = password_hash(input.password).await?;
    register_route(&state, &hooks, &account.username, &mut input.config).await?;
    let guard = state.mapping_gate.clone().write_owned().await;
    recheck_config_write(
        &permissions,
        &state,
        &headers,
        &account.username,
        "/api/v1/public-routes",
        &Method::POST,
    )
    .await?;
    web_ports::validate(&state, &native, &account.username, &mut input.config, None).await?;
    relay::validate(
        &state,
        &account.username,
        input.config.relay_protocol,
        input.config.relay_compression,
        input.config.members().map(|(id, _)| id),
    )
    .await?;
    let reservation = (!uses_endpoint_ingress(&input.config))
        .then(|| {
            endpoints
                .reserve_route(&input.config)
                .map_err(configuration::listen_error)
        })
        .transpose()?;
    let audit_owner = account.username.clone();
    configuration::complete(async move {
        let _guard = guard;
        let change = state
            .db
            .create_public_route(&account.username, input.config, password)
            .await
            .map_err(configuration::write_error)?;
        state
            .history
            .operation(&audit_owner, &change.route.id, "create", "public_route");
        if let Some(reservation) = reservation {
            reservation.activate();
        }
        configuration::finish(&state, &endpoints, &change).await;
        Ok(configuration::response(change))
    })
    .await
}

async fn update_route(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    Extension(native): Extension<Arc<tunnel_gateway::NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    (Extension(permissions), headers): (Extension<RolePermissions>, HeaderMap),
    Path(id): Path<String>,
    Json(mut input): Json<RouteUpdate>,
) -> Api {
    write_guard(&headers)?;
    reject_grouped_config(&input.config)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    let old = owned_route(&state, owner, &id).await?;
    reject_grouped_config(&old.config)?;
    if old.revision != input.revision {
        return Err(conflict());
    }
    require_listener_port(&input.config)?;
    let password = password_hash(input.password).await?;
    let password = match (&input.config.username, password) {
        (Some(username), None) if Some(username) == old.config.username.as_ref() => {
            old.password_hash.clone()
        }
        (_, hash) => hash,
    };
    if input.config.enabled {
        register_route(&state, &hooks, owner, &mut input.config).await?;
    }
    let guard = state.mapping_gate.clone().write_owned().await;
    recheck_config_write(
        &permissions,
        &state,
        &headers,
        owner,
        "/api/v1/public-routes/{id}",
        &Method::PUT,
    )
    .await?;
    // 只有凭据和路由信息均未变更的纯停用操作可以跳过当前证书校验。
    let previous = (password == old.password_hash).then_some(&old.config);
    web_ports::validate(&state, &native, owner, &mut input.config, previous).await?;
    if input.config.enabled
        || input.config.relay_protocol != old.config.relay_protocol
        || input.config.relay_compression != old.config.relay_compression
        || input
            .config
            .members()
            .map(|(provider, _)| provider)
            .ne(old.config.members().map(|(provider, _)| provider))
    {
        relay::validate(
            &state,
            owner,
            input.config.relay_protocol,
            input.config.relay_compression,
            input.config.members().map(|(id, _)| id),
        )
        .await?;
    }
    let reservation = (!uses_endpoint_ingress(&input.config))
        .then(|| {
            endpoints
                .reserve_route(&input.config)
                .map_err(configuration::listen_error)
        })
        .transpose()?;
    let audit_owner = account.username.clone();
    configuration::complete(async move {
        let owner = &account.username;
        let change = state
            .db
            .update_public_route(&old, input.config, password)
            .await
            .map_err(configuration::write_error)?
            .ok_or_else(conflict)?;
        state
            .history
            .operation(&audit_owner, &id, "update", "public_route");
        if let Some(reservation) = reservation {
            reservation.activate();
        }
        let updated = &change.route;
        endpoints.invalidate_health(&id);
        if requires_revocation(&old, updated) {
            state.stop_route(owner, &updated.runtime_path()).await;
        }
        let release = if old.config.enabled
            && (!updated.config.enabled
                || old.config.kind != updated.config.kind
                || old.config.listen_port != updated.config.listen_port
                || endpoint_scope(&old.config) != endpoint_scope(&updated.config)
                || old.config.web_http3 != updated.config.web_http3)
        {
            endpoints.close_unused(&state.db).await
        } else {
            Ok(())
        };
        configuration::finish(&state, &endpoints, &change).await;
        drop(guard);
        if old.config.enabled && !updated.config.enabled {
            notify_close(
                &state,
                &hooks,
                &old,
                &change.operation_id,
                CloseMapping::DisablePublicRoute,
            );
        }
        release.map_err(configuration::release_error)?;
        Ok(configuration::response(change))
    })
    .await
}

fn requires_revocation(previous: &PublicRoute, current: &PublicRoute) -> bool {
    let (before, after) = (&previous.config, &current.config);
    // 标识、权限或成员改变时撤销存量流。单目标地址和改写头更新允许旧连接排空。
    !after.enabled
        || before.host != after.host
        || before.kind != after.kind
        || before.path != after.path
        || before.listen_port != after.listen_port
        || endpoint_scope(before) != endpoint_scope(after)
        || before.web_tls != after.web_tls
        || before.web_http3 != after.web_http3
        || before.username != after.username
        || before.route_user != after.route_user
        || before.provider != after.provider
        || before.backends != after.backends
        || (!after.backends.is_empty() && before.target != after.target)
        || before.force_https != after.force_https
        || before.connect_passthrough != after.connect_passthrough
        || before.proxy_protocol != after.proxy_protocol
        || previous.password_hash != current.password_hash
}

async fn delete_route(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    Extension(hooks): Extension<ServerHooks>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(id): Path<String>,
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
        "/api/v1/public-routes/{id}",
        &Method::DELETE,
    )
    .await?;
    let route = owned_route(&state, owner, &id).await?;
    reject_grouped_config(&route.config)?;
    let audit_owner = account.username.clone();
    configuration::complete(async move {
        let owner = &account.username;
        let change = state
            .db
            .delete_public_route(route)
            .await
            .map_err(failure)?
            .ok_or_else(|| not_found("公网路由不存在"))?;
        state
            .history
            .operation(&audit_owner, &id, "delete", "public_route");
        endpoints.invalidate_health(&id);
        state
            .forget_route(owner, &change.route.runtime_path())
            .await;
        let release = if change.route.config.enabled {
            endpoints.close_unused(&state.db).await
        } else {
            Ok(())
        };
        configuration::finish(&state, &endpoints, &change).await;
        drop(guard);
        if change.route.config.enabled {
            notify_close(
                &state,
                &hooks,
                &change.route,
                &change.operation_id,
                CloseMapping::DeletePublicRoute,
            );
        }
        release.map_err(configuration::release_error)?;
        Ok(Json(json!({
            "deleted": true,
            "operation_id": change.operation_id,
            "revision": change.revision,
        })))
    })
    .await
}

fn notify_close(
    state: &Arc<State>,
    hooks: &ServerHooks,
    route: &PublicRoute,
    operation: &str,
    action: CloseMapping,
) {
    hooks.notify_mapping_closed(
        state,
        &route.owner,
        HookRoute::public(&route.config),
        uuid::Uuid::parse_str(operation).ok(),
        action,
    );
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

fn reject_grouped_config(config: &PublicRouteConfig) -> Result<(), ApiError> {
    if config.ingress_id.is_some() || config.kind.is_socket() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "请在路由穿透入口下管理 URL 路径",
        ));
    }
    Ok(())
}

fn not_found(message: &'static str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, message)
}

//! 管理路由入口下的 URL 路径及转发目标。

use super::super::{
    configuration, conflict, not_found, owned_route, register_route, requires_revocation,
    status::{SOCKET_PATH, health_json},
};
use super::{Revision, ingress, web_ports};
use crate::role_permissions::{RolePermissions, can_edit_config, recheck_config_write};
use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, Method},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::HashSet, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_gateway::{NativeIngress, PublicEndpoints, ServerHooks};
use tunnel_session::State;
use tunnel_storage::{
    PublicHealthCheck, PublicRoute, PublicRouteConfig, PublicSocketTarget, SERVER_PROVIDER,
};
use uuid::Uuid;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PathInput {
    label: String,
    path: String,
    enabled: bool,
    targets: Vec<PublicSocketTarget>,
    #[serde(
        default,
        deserialize_with = "crate::health::present",
        skip_serializing_if = "Option::is_none"
    )]
    health_check: Option<Option<PublicHealthCheck>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revision: Option<i64>,
}

async fn online_clients(state: &State, routes: &[PublicRoute]) -> HashSet<String> {
    let controls = state.controls.lock().await;
    routes
        .iter()
        .flat_map(|route| &route.config.targets)
        .filter(|item| item.provider != SERVER_PROVIDER && controls.contains_key(&item.provider))
        .map(|item| item.provider.clone())
        .collect()
}

fn path_view(
    mut route: PublicRoute,
    listening: bool,
    endpoints: &PublicEndpoints,
    editable: bool,
    online: &HashSet<String>,
) -> serde_json::Value {
    let waiting = !listening && route.config.enabled && route.config.health_check.is_some();
    let health = health_json(endpoints.health(&route), waiting);
    let targets = route
        .config
        .targets
        .iter()
        .zip(endpoints.member_health(&route))
        .map(|(item, snapshot)| {
            json!({
                "provider":item.provider, "target":item.target, "protocol":item.protocol,
                "online":item.provider == SERVER_PROVIDER || online.contains(&item.provider),
                "health":health_json(snapshot, waiting),
            })
        })
        .collect::<Vec<_>>();
    if !editable {
        crate::health::redact(&mut route.config.health_check);
    }
    json!({
        "id":route.id, "revision":route.revision, "label":route.config.label, "path":route.config.path,
        "enabled":route.config.enabled, "listening":listening, "targets":targets,
        "health":health, "health_check":route.config.health_check,
    })
}

async fn saved_path(
    state: &State,
    endpoints: &PublicEndpoints,
    route: PublicRoute,
    editable: bool,
) -> Api {
    let online = online_clients(state, std::slice::from_ref(&route)).await;
    let listening = route.config.enabled && endpoints.listens_route(&route.config);
    Ok(Json(path_view(
        route, listening, endpoints, editable, &online,
    )))
}

pub(super) async fn paths(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let editable = can_edit_config(&permissions, &account, SOCKET_PATH, &Method::PUT).await;
    let _guard = state.mapping_gate.read().await;
    let owner = &account.username;
    ingress(&state, owner, id).await?;
    let (rows, permitted) = tokio::try_join!(
        state.db.route_ingress_paths(owner, id),
        state.db.permitted_public_route_ids(owner),
    )
    .map_err(failure)?;
    let online = online_clients(&state, &rows).await;
    let paths: Vec<_> = rows
        .into_iter()
        .map(|row| {
            let listening = row.config.enabled
                && permitted.contains(&row.id)
                && endpoints.listens_route(&row.config);
            path_view(row, listening, &endpoints, editable, &online)
        })
        .collect();
    Ok(Json(json!(paths)))
}

async fn prepare_path(
    state: &State,
    native: &NativeIngress,
    hooks: &ServerHooks,
    owner: &str,
    id: Uuid,
    input: PathInput,
    previous: Option<&PublicRouteConfig>,
) -> Result<PublicRouteConfig, ApiError> {
    let row = ingress(state, owner, id).await?;
    let mut config = PublicRouteConfig::socket_path(
        input.label,
        row.host,
        row.kind,
        row.port,
        input.path,
        input.targets,
        input.enabled,
    )
    .map_err(configuration::write_error)?;
    config.ingress_id = Some(id);
    // 路径和探测作为同一份配置进行校验、预约与持久化。
    config.health_check = input.health_check.flatten();
    web_ports::validate(state, native, owner, &mut config, previous).await?;
    if config.enabled || previous.is_none() {
        register_route(state, hooks, owner, &mut config).await?;
    }
    Ok(config)
}

pub(super) async fn create_path(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    (Extension(permissions), headers): (Extension<RolePermissions>, HeaderMap),
    Path(id): Path<Uuid>,
    Json(input): Json<PathInput>,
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
        "/api/v1/route-ingresses/{id}/paths",
        &Method::POST,
    )
    .await?;
    let editable = can_edit_config(&permissions, &account, SOCKET_PATH, &Method::PUT).await;
    let config = prepare_path(&state, &native, &hooks, owner, id, input, None).await?;
    let reservation = endpoints
        .reserve_route(&config)
        .map_err(configuration::listen_error)?;
    configuration::complete(async move {
        let _guard = guard;
        let owner = &account.username;
        let change = state
            .db
            .create_public_route(owner, config, None)
            .await
            .map_err(configuration::write_error)?;
        state
            .history
            .operation(owner, &change.route.id, "create", "route_path");
        reservation.activate();
        configuration::finish(&state, &endpoints, &change).await;
        saved_path(&state, &endpoints, change.route, editable).await
    })
    .await
}

async fn child(
    state: &State,
    owner: &str,
    ingress_id: Uuid,
    path_id: Uuid,
) -> Result<PublicRoute, ApiError> {
    let row = owned_route(state, owner, &path_id.to_string()).await?;
    if row.config.ingress_id != Some(ingress_id) {
        return Err(not_found("入口下的 URL 路径不存在"));
    }
    Ok(row)
}

pub(super) async fn update_path(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    (Extension(permissions), headers): (Extension<RolePermissions>, HeaderMap),
    Path((id, path_id)): Path<(Uuid, Uuid)>,
    Json(mut input): Json<PathInput>,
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
        SOCKET_PATH,
        &Method::PUT,
    )
    .await?;
    let before = child(&state, owner, id, path_id).await?;
    if input.revision != Some(before.revision) {
        return Err(conflict());
    }
    if input.health_check.is_none() {
        input.health_check = Some(before.config.health_check.clone());
    }
    let config = prepare_path(
        &state,
        &native,
        &hooks,
        owner,
        id,
        input,
        Some(&before.config),
    )
    .await?;
    let reservation = endpoints
        .reserve_route(&config)
        .map_err(configuration::listen_error)?;
    configuration::complete(async move {
        let _guard = guard;
        let owner = &account.username;
        let change = state
            .db
            .update_public_route(&before, config, None)
            .await
            .map_err(configuration::write_error)?
            .ok_or_else(conflict)?;
        state
            .history
            .operation(owner, &path_id.to_string(), "update", "route_path");
        reservation.activate();
        endpoints.invalidate_health(&before.id);
        // 仅调整探测参数时保留存量 WebSocket 会话，后续调度读取新一代健康状态。
        let updated = &change.route;
        if requires_revocation(&before, updated)
            || before.config.port != updated.config.port
            || before.config.targets != updated.config.targets
            || before.config.label != updated.config.label
        {
            state.stop_route(owner, &before.runtime_path()).await;
        }
        let release = if before.config.enabled && !change.route.config.enabled {
            endpoints.close_unused(&state.db).await
        } else {
            Ok(())
        };
        configuration::finish(&state, &endpoints, &change).await;
        release.map_err(configuration::release_error)?;
        saved_path(&state, &endpoints, change.route, true).await
    })
    .await
}

pub(super) async fn remove_path(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path((id, path_id)): Path<(Uuid, Uuid)>,
    Query(input): Query<Revision>,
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
        SOCKET_PATH,
        &Method::DELETE,
    )
    .await?;
    let before = child(&state, owner, id, path_id).await?;
    if input.revision != before.revision {
        return Err(conflict());
    }
    configuration::complete(async move {
        let _guard = guard;
        let owner = &account.username;
        let change = state
            .db
            .delete_public_route(before)
            .await
            .map_err(failure)?
            .ok_or_else(conflict)?;
        state
            .history
            .operation(owner, &path_id.to_string(), "delete", "route_path");
        endpoints.invalidate_health(&change.route.id);
        state
            .forget_route(owner, &change.route.runtime_path())
            .await;
        let release = if change.route.config.enabled {
            endpoints.close_unused(&state.db).await
        } else {
            Ok(())
        };
        configuration::finish(&state, &endpoints, &change).await;
        release.map_err(configuration::release_error)?;
        Ok(Json(json!({"deleted":true})))
    })
    .await
}

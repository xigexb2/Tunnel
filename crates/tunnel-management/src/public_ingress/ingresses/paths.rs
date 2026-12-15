//! 管理路由入口下的 URL 路径及转发目标。

use super::super::{configuration, conflict, not_found, owned_route, register_route};
use super::{Revision, ensure_owned_domain, ingress, web_ports};
use crate::role_permissions::{RolePermissions, recheck_config_write};
use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, Method},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::{NativeIngress, PublicEndpoints, ServerHooks};
use tunnel_session::State;
use tunnel_storage::{PublicRoute, PublicRouteConfig, PublicSocketTarget};
use uuid::Uuid;

#[derive(Deserialize, Serialize)]
pub(super) struct PathInput {
    label: String,
    path: String,
    enabled: bool,
    targets: Vec<PublicSocketTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revision: Option<i64>,
}

fn path_view(route: PublicRoute, listening: bool) -> serde_json::Value {
    json!({
        "id":route.id, "revision":route.revision, "label":route.config.label, "path":route.config.path,
        "enabled":route.config.enabled, "listening":listening, "targets":route.config.targets,
    })
}

pub(super) async fn paths(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    let owner = &account.username;
    ingress(&state, owner, id).await?;
    let (rows, permitted) = tokio::try_join!(
        state.db.route_ingress_paths(owner, id),
        state.db.permitted_public_route_ids(owner),
    )
    .map_err(failure)?;
    let paths: Vec<_> = rows
        .into_iter()
        .map(|row| {
            let listening = row.config.enabled
                && permitted.contains(&row.id)
                && endpoints.listens_route(&row.config);
            path_view(row, listening)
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
    creating: bool,
) -> Result<PublicRouteConfig, ApiError> {
    let row = ingress(state, owner, id).await?;
    if input.enabled {
        ensure_owned_domain(state, owner, &row.host, row.kind).await?;
    }
    let mut config = PublicRouteConfig::socket_path(
        input.label,
        row.host,
        row.kind,
        row.port,
        input.path,
        input.targets,
        input.enabled,
    )
    .map_err(failure)?;
    config.ingress_id = Some(id);
    web_ports::validate(state, native, owner, &mut config, creating).await?;
    if config.enabled || creating {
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
    let config = prepare_path(&state, &native, &hooks, owner, id, input, true).await?;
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
        reservation.activate();
        configuration::finish(&state, &endpoints, &change).await;
        let listening =
            change.route.config.enabled && endpoints.listens_route(&change.route.config);
        Ok(Json(path_view(change.route, listening)))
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
        "/api/v1/route-ingresses/{id}/paths/{path_id}",
        &Method::PUT,
    )
    .await?;
    let before = child(&state, owner, id, path_id).await?;
    if input.revision != Some(before.revision) {
        return Err(conflict());
    }
    let config = prepare_path(&state, &native, &hooks, owner, id, input, false).await?;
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
        reservation.activate();
        state.stop_route(owner, &before.runtime_path()).await;
        let release = if before.config.enabled && !change.route.config.enabled {
            endpoints.close_unused(&state.db).await
        } else {
            Ok(())
        };
        configuration::finish(&state, &endpoints, &change).await;
        release.map_err(configuration::release_error)?;
        let listening =
            change.route.config.enabled && endpoints.listens_route(&change.route.config);
        Ok(Json(path_view(change.route, listening)))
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
        "/api/v1/route-ingresses/{id}/paths/{path_id}",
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

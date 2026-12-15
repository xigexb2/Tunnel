//! 管理原生负载组和各目标的主动探测状态。

use super::{Api, ApiError, auth, failure, mappings, write_guard};
use crate::role_permissions::{RolePermissions, can_edit_config, recheck_config_write};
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
use tunnel_gateway::{HealthSnapshot, NativeIngress};
use tunnel_session::State;
use tunnel_storage::{
    Mapping, NativeBackend, PublicHealthCheck,
    configuration_history::{Operation, Phase, ResourceKind},
};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackendUpdate {
    backends: Vec<NativeBackend>,
    #[serde(default, deserialize_with = "crate::health::present")]
    health_check: Option<Option<PublicHealthCheck>>,
}

const BACKEND_PATH: &str = "/api/v1/native-route-backends/{*path}";

pub(super) fn router() -> Router<Arc<State>> {
    Router::new().route(BACKEND_PATH, get(read).put(update))
}

async fn read(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let editable = can_edit_config(&permissions, &account, BACKEND_PATH, &Method::PUT).await;
    let _guard = state.mapping_gate.read().await;
    let owner = &account.username;
    let mapping = require_native(&state, owner, &format!("/{path}")).await?;
    let backends = state
        .db
        .native_route_backends(owner, &mapping.path)
        .await
        .map_err(failure)?;
    let mut health = state
        .db
        .native_route_health(owner, &mapping.path)
        .await
        .map_err(failure)?;
    if !editable {
        crate::health::redact(&mut health);
    }
    let snapshots = native.backend_health(owner, &mapping.path).await;
    view(&state, &mapping, &backends, health, &snapshots).await
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(mut input): Json<BackendUpdate>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let guard = state.mapping_gate.clone().write_owned().await;
    recheck_config_write(
        &permissions,
        &state,
        &headers,
        &account.username,
        BACKEND_PATH,
        &Method::PUT,
    )
    .await?;
    let path = format!("/{path}");
    // 请求取消后仍完成已提交的快照发布，避免监听和持久化配置分离。
    tokio::spawn(async move {
        let _guard = guard;
        let owner = &account.username;
        let mapping = require_native(&state, owner, &path).await?;
        mappings::lifecycle::check_idle(&state, owner, &path).await?;
        tunnel_storage::validate_native_backends(&mapping, &input.backends).map_err(failure)?;
        for backend in &mut input.backends {
            backend.normalize().map_err(failure)?;
        }
        mappings::relay::validate(
            &state,
            owner,
            mapping.relay_protocol,
            mapping.relay_compression,
            std::iter::once(mapping.provider.as_str()).chain(
                input
                    .backends
                    .iter()
                    .map(|backend| backend.provider.as_str()),
            ),
        )
        .await?;
        let previous = state
            .db
            .native_route_backends(owner, &path)
            .await
            .map_err(failure)?;
        let previous_health = state
            .db
            .native_route_health(owner, &path)
            .await
            .map_err(failure)?;
        let mut health = input
            .health_check
            .unwrap_or_else(|| previous_health.clone());
        if let Some(health) = &mut health {
            tunnel_storage::normalize_native_health(&mapping, health)
                .map_err(crate::public_ingress::configuration::write_error)?;
        }
        let reapply = mapping.enabled && !native.listening(owner, &path).await;
        let changed = previous != input.backends || previous_health != health;
        let mut event = None;
        if changed || reapply {
            let id = Uuid::new_v4().to_string();
            let revision = state
                .db
                .next_native_group_revision(owner, &path)
                .await
                .map_err(failure)?;
            let operation = Operation {
                id: &id,
                owner,
                resource: &path,
                device: "",
                action: "configure",
                kind: ResourceKind::NativeGroup,
                revision,
            };
            if !mapping.enabled
                && !input.backends.is_empty()
                && !state
                    .db
                    .native_port_permitted_for(owner, &mapping, &input.backends)
                    .await
                    .map_err(failure)?
            {
                state
                    .db
                    .record_configuration_event(
                        &operation,
                        Phase::Failed,
                        "",
                        "gateway_port_denied",
                    )
                    .await
                    .map_err(failure)?;
                return Err(mappings::pool_denied());
            }
            let mut change = match native
                .prepare_managed_backends(&state, owner, &mapping, input.backends.clone())
                .await
            {
                Ok(change) => change,
                Err(error) => {
                    state
                        .db
                        .record_configuration_event(
                            &operation,
                            Phase::Failed,
                            "",
                            "gateway_reservation_failed",
                        )
                        .await
                        .map_err(failure)?;
                    return Err(mappings::port_error(error));
                }
            };
            change.set_health_check(health.clone());
            if let Err(error) = state
                .db
                .save_native_route_backends(&operation, &mapping, &input.backends, health.as_ref())
                .await
            {
                state
                    .db
                    .record_configuration_event(&operation, Phase::Failed, "", "group_write_failed")
                    .await
                    .map_err(failure)?;
                return Err(failure(error));
            }
            if previous != input.backends {
                state.stop_route(owner, &path).await;
            }
            native.publish(&state, owner, mapping.clone(), change).await;
            let applied = native
                .record_group_configuration(&state, &operation, &mapping)
                .await
                .map_err(failure)?;
            state.history.operation(
                owner,
                &path,
                "native_group_saved",
                if applied { "success" } else { "failed" },
            );
            event = Some((id, revision, applied));
        }
        let snapshots = native.backend_health(owner, &path).await;
        let Json(mut response) =
            view(&state, &mapping, &input.backends, health, &snapshots).await?;
        if let Some((id, revision, applied)) = event {
            response["operation_id"] = json!(id);
            response["configuration_revision"] = json!(revision.to_string());
            response["configuration_state"] = json!(if applied {
                "platform_applied"
            } else {
                "failed"
            });
        }
        Ok(Json(response))
    })
    .await
    .map_err(failure)?
}

async fn require_native(state: &State, owner: &str, path: &str) -> Result<Mapping, ApiError> {
    let mapping = state
        .db
        .mapping(owner, path)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "映射不存在"))?;
    if mapping.port.is_none() || !matches!(mapping.kind.as_str(), "tcp" | "udp") {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "仅原生 TCP 和 UDP 映射支持多目标配置",
        ));
    }
    Ok(mapping)
}

async fn view(
    state: &State,
    mapping: &Mapping,
    backends: &[NativeBackend],
    health: Option<PublicHealthCheck>,
    snapshots: &[HealthSnapshot],
) -> Api {
    let controls = state.controls.lock().await;
    let members: Vec<_> = std::iter::once((mapping.provider.as_str(), mapping.target.clone()))
        .chain(
            backends
                .iter()
                .map(|item| (item.provider.as_str(), item.target.to_string())),
        )
        .enumerate()
        .map(|(index, (provider, target))| {
            json!({
                "provider": provider,
                "target": target,
                "online": provider == tunnel_storage::SERVER_PROVIDER || controls.contains_key(provider),
                "health": snapshots.get(index),
            })
        })
        .collect();
    Ok(Json(
        json!({"backends": backends, "members": members, "health_check": health}),
    ))
}

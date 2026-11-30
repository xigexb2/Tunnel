//! 管理原生负载组和各目标的主动探测状态。

use super::{Api, ApiError, auth, failure, mappings, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::{Deserialize, Deserializer};
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::{HealthSnapshot, NativeIngress};
use tunnel_session::State;
use tunnel_storage::{Mapping, NativeBackend, PublicHealthCheck};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackendUpdate {
    backends: Vec<NativeBackend>,
    #[serde(default, deserialize_with = "present_health")]
    health_check: Option<Option<PublicHealthCheck>>,
}

fn present_health<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<Option<Option<PublicHealthCheck>>, D::Error> {
    Option::deserialize(input).map(Some)
}

pub(super) fn router() -> Router<Arc<State>> {
    Router::new().route(
        "/api/v1/native-route-backends/{*path}",
        get(read).put(update),
    )
}

async fn read(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    let owner = &account.username;
    let mapping = require_native(&state, owner, &format!("/{path}")).await?;
    let backends = state
        .db
        .native_route_backends(owner, &mapping.path)
        .await
        .map_err(failure)?;
    let health = state
        .db
        .native_route_health(owner, &mapping.path)
        .await
        .map_err(failure)?;
    let snapshots = native.backend_health(owner, &mapping.path).await;
    view(&state, &mapping, &backends, health, &snapshots).await
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Json(mut input): Json<BackendUpdate>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let guard = state.mapping_gate.clone().write_owned().await;
    let path = format!("/{path}");
    // 请求取消后仍完成已提交的快照发布，避免监听和持久化配置分离。
    tokio::spawn(async move {
        let _guard = guard;
        let owner = &account.username;
        let mapping = require_native(&state, owner, &path).await?;
        tunnel_storage::validate_native_backends(&mapping, &input.backends).map_err(failure)?;
        for backend in &mut input.backends {
            backend.normalize().map_err(failure)?;
        }
        mappings::relay::validate(
            &state,
            owner,
            mapping.relay_protocol,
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
            tunnel_storage::normalize_native_health(&mapping, health).map_err(failure)?;
        }
        if previous != input.backends || previous_health != health {
            if !mapping.enabled
                && !input.backends.is_empty()
                && !state
                    .db
                    .native_port_permitted_for(owner, &mapping, &input.backends)
                    .await
                    .map_err(failure)?
            {
                return Err(mappings::pool_denied());
            }
            let mut change = native
                .prepare_managed_backends(&state, owner, &mapping, input.backends.clone())
                .await
                .map_err(mappings::port_error)?;
            change.set_health_check(health.clone());
            state
                .db
                .save_native_route_backends(owner, &mapping, &input.backends, health.as_ref())
                .await
                .map_err(failure)?;
            if previous != input.backends {
                mappings::relay::validate(
                    &state,
                    owner,
                    mapping.relay_protocol,
                    std::iter::once(mapping.provider.as_str()).chain(
                        input
                            .backends
                            .iter()
                            .map(|backend| backend.provider.as_str()),
                    ),
                )
                .await?;
                state.stop_route(owner, &path).await;
            }
            native.publish(&state, owner, mapping.clone(), change).await;
            state
                .history
                .operation(owner, &path, "native_group_saved", "success");
        }
        let snapshots = native.backend_health(owner, &path).await;
        view(&state, &mapping, &input.backends, health, &snapshots).await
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
    let primary = mapping.target.parse().map_err(failure)?;
    let controls = state.controls.lock().await;
    let members: Vec<_> = std::iter::once((mapping.provider.as_str(), primary))
        .chain(
            backends
                .iter()
                .map(|item| (item.provider.as_str(), item.target)),
        )
        .enumerate()
        .map(|(index, (provider, target))| {
            json!({
                "provider": provider,
                "target": target,
                "online": controls.contains_key(provider),
                "health": snapshots.get(index),
            })
        })
        .collect();
    Ok(Json(
        json!({"backends": backends, "members": members, "health_check": health}),
    ))
}

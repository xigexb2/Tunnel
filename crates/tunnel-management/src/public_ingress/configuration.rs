//! 公网监听共享套接字，接入时实时读取已启用的路由版本。

use super::ApiError;
use axum::{Json, http::StatusCode};
use serde::Serialize;
use serde_json::{Value, json};
use tunnel_gateway::PublicEndpoints;
use tunnel_session::State;
use tunnel_storage::{
    PublicRoute, PublicRouteChange,
    configuration_history::{Operation, Phase},
};

pub(super) fn listen_error(error: anyhow::Error) -> ApiError {
    tracing::warn!(%error, "公网专用入口绑定失败");
    ApiError(
        StatusCode::CONFLICT,
        "无法绑定公网入口，请检查监听地址、端口占用和证书后重试",
    )
}

pub(super) fn release_error(error: anyhow::Error) -> ApiError {
    tracing::warn!(%error, "公网配置已保存，专用监听等待释放");
    ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "公网配置已保存，端口释放正在恢复，请刷新后确认",
    )
}

pub(super) fn response(change: PublicRouteChange) -> Json<Value> {
    #[derive(Serialize)]
    struct Saved {
        #[serde(flatten)]
        route: PublicRoute,
        operation_id: String,
    }
    Json(json!(Saved {
        route: change.route,
        operation_id: change.operation_id
    }))
}

pub(super) async fn finish(state: &State, endpoints: &PublicEndpoints, change: &PublicRouteChange) {
    if change.route.config.kind == tunnel_storage::PublicKind::Http {
        state.domain_certificates_changed.send_replace(());
    }
    if let Err(error) = confirm(state, endpoints, &change.operation()).await {
        tracing::warn!(operation = change.operation_id, %error, "公网路由确认记录等待恢复");
    }
}

pub async fn recover_public_configuration(
    state: &State,
    endpoints: &PublicEndpoints,
) -> anyhow::Result<()> {
    let _guard = state.mapping_gate.write().await;
    loop {
        let events = state.db.pending_public_routes().await?;
        if events.is_empty() {
            return Ok(());
        }
        for event in events {
            confirm(state, endpoints, &event.operation()).await?;
        }
    }
}

async fn confirm(
    state: &State,
    endpoints: &PublicEndpoints,
    operation: &Operation<'_>,
) -> anyhow::Result<()> {
    let current = state
        .db
        .public_route(operation.owner, operation.resource)
        .await?;
    let (phase, reason) = match current {
        None if operation.action == "delete" => (Phase::PlatformApplied, "gateway_removed"),
        None => (Phase::Superseded, "public_route_removed"),
        Some(route) if route.revision > operation.revision => (Phase::Superseded, "newer_revision"),
        Some(route) if route.revision == operation.revision && operation.action != "delete" => {
            if !route.config.enabled {
                (Phase::PlatformApplied, "gateway_disabled")
            } else if endpoints.listens_route(&route.config) {
                (Phase::PlatformApplied, "gateway_listening")
            } else {
                (Phase::Failed, "public_listener_unavailable")
            }
        }
        Some(_) => (Phase::Failed, "gateway_snapshot_unavailable"),
    };
    state
        .db
        .record_configuration_event(operation, phase, "", reason)
        .await
}

//! 公网路由列表附带监听、健康检查和中继状态。

use super::{
    Api, AppState, Arc, Extension, HeaderMap, Json, Permission, PublicEndpoints, State, auth,
    failure, json, relay,
};
use serde_json::Value;
use std::collections::HashMap;
use tunnel_gateway::HealthSnapshot;
use tunnel_storage::PublicKind;

pub(super) async fn routes(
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
    let online: HashMap<_, _> = {
        let controls = state.controls.lock().await;
        routes
            .iter()
            .flat_map(|route| route.config.members())
            .map(|(provider, _)| provider)
            .filter_map(|provider| {
                controls.get(provider).map(|control| {
                    (
                        provider.to_owned(),
                        (control.relay_protocols, control.relay_compression),
                    )
                })
            })
            .collect()
    };
    let rows: Vec<_> = routes
        .into_iter()
        .map(|route| {
            let path = route.runtime_path();
            let stats = metrics.get(&path);
            let listening = route.config.enabled && endpoints.listens_route(&route.config);
            let members: Vec<_> = route
                .config
                .members()
                .zip(endpoints.member_health(&route))
                .map(|((provider, target), health)| {
                    json!({
                        "provider": provider, "target": target, "online": online.contains_key(provider),
                        "health": health_json(health),
                    })
                })
                .collect();
            json!({
                "route": route, "listening": listening, "security_group_id": bindings.get(&path),
                "health": health_json(endpoints.health(&route)), "members": members,
                "effective_relay_protocol": relay::effective(
                    &state, route.config.relay_protocol,
                    route.config.members().map(|(id, _)| online.get(id).and_then(|status| status.0)),
                ),
                "effective_relay_compression": relay::effective_compression(
                    route.config.relay_compression,
                    route.config.members().map(|(id, _)| online.get(id).and_then(|status| status.1)),
                ),
                "relay_protocol_source": relay::source(route.config.relay_protocol),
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
        "listener_mode": if endpoints.on_demand() { "on_demand" } else { "always_on" },
        "endpoints": {"http": endpoints.http, "https": endpoints.https, "tcpmux": endpoints.tcpmux,
            "https_terminate": endpoints.https_terminate, "https_http3": endpoints.https_http3},
        "bound_endpoints": {
            "http": endpoints.http.filter(|_| endpoints.listens(PublicKind::Http)),
            "https": endpoints.https.filter(|_| endpoints.listens(PublicKind::Https)),
            "tcpmux": endpoints.tcpmux.filter(|_| endpoints.listens(PublicKind::Tcpmux)),
            "https_terminate": endpoints.https_terminate.filter(|_| endpoints.listens(PublicKind::Http)),
            "https_http3": endpoints.https_http3.filter(|_| endpoints.listens(PublicKind::Http)),
        }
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

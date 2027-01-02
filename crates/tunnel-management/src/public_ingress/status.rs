//! 公网路由列表附带监听、健康检查和中继状态。

use super::{
    Api, AppState, Arc, Extension, HeaderMap, Json, Permission, PublicEndpoints, State, auth,
    failure, json, relay,
};
use crate::role_permissions::{RolePermissions, can_edit_config};
use axum::http::Method;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use tunnel_gateway::HealthSnapshot;
use tunnel_protocol::endpoint_port_status::Usage;
use tunnel_storage::SERVER_PROVIDER;

pub(super) const SOCKET_PATH: &str = "/api/v1/route-ingresses/{id}/paths/{path_id}";

pub(super) async fn routes(
    AppState(state): AppState<Arc<State>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let view_headers = can_edit_config(
        &permissions,
        &account,
        "/api/v1/public-routes/{id}",
        &Method::PUT,
    )
    .await;
    // 独立路径也可能出现在公网路由列表，配置可见性须按实际写入口判断。
    let view_paths = can_edit_config(&permissions, &account, SOCKET_PATH, &Method::PUT).await;
    let owner = &account.username;
    // 路由、端口授权、监听与安全组采用同一份配置快照，避免切换端口期间混用两代状态。
    let (routes, bindings) = {
        let _guard = state.mapping_gate.read().await;
        let (routes, permitted, bindings) = tokio::try_join!(
            state.db.public_routes(owner),
            state.db.permitted_public_route_ids(owner),
            state.db.security_bindings(owner),
        )
        .map_err(failure)?;
        let mut remote = HashMap::new();
        let ids = routes
            .iter()
            .flat_map(|route| route.config.ingress_endpoints.iter())
            .collect::<HashSet<_>>();
        for id in ids {
            remote.insert(id.clone(), state.endpoint_port_status.snapshot(id).await);
        }
        let rows: Vec<_> = routes
            .into_iter()
            .map(|route| {
                let config = &route.config;
                let listening = permitted.contains(&route.id)
                    && if config.ingress_endpoints.is_empty() {
                        endpoints.listens_route(config)
                    } else {
                        // 每个已选节点均须确认对应传输已监听，含 HTTP/3 同号 UDP。
                        config.listener_port().is_some_and(|port| {
                            config.ingress_endpoints.iter().all(|id| {
                                remote.get(id).is_some_and(|statuses| {
                                    config.listener_protocols().iter().all(|protocol| {
                                        statuses.get(&(port, *protocol)) == Some(&Usage::Used)
                                    })
                                })
                            })
                        })
                    };
                let health = endpoints.health(&route);
                let members = endpoints.member_health(&route);
                (route, listening, health, members)
            })
            .collect();
        (rows, bindings)
    };
    let metrics: HashMap<_, _> = state.route_metrics(owner).await.into_iter().collect();
    let bindings: HashMap<_, _> = bindings
        .into_iter()
        .map(|binding| (binding.path, binding.group_id))
        .collect();
    let online: HashMap<_, _> = {
        let controls = state.controls.lock().await;
        routes
            .iter()
            .flat_map(|(route, ..)| route.config.members())
            .map(|(provider, _)| provider)
            .filter(|provider| *provider != SERVER_PROVIDER)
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
        .map(|(mut route, listening, health, member_health)| {
            let path = route.runtime_path();
            let stats = metrics.get(&path);
            // 同端口的其他路由仍可能在运行，失去授权时不得沿用本路由旧的健康读数。
            let waiting = !listening && route.config.enabled && route.config.health_check.is_some();
            let members: Vec<_> = route
                .config
                .members()
                .zip(member_health)
                .map(|((provider, target), health)| {
                    // 直连不依赖控制会话，目标能否访问仍由健康检查独立判定。
                    let connected = provider == SERVER_PROVIDER || online.contains_key(provider);
                    json!({
                        "provider": provider, "target": target, "online": connected,
                        "health": health_json(health, waiting),
                    })
                })
                .collect();
            let editable = if route.config.kind.is_socket() { view_paths } else { view_headers };
            if !editable {
                crate::health::redact(&mut route.config.health_check);
            }
            let mut route_config = json!(route);
            if !view_headers && let Some(config) = route_config.get_mut("config") {
                for key in ["request_header_rules", "response_header_rules"] {
                    if let Some(rules) = config.get_mut(key) {
                        crate::mappings::redact_fixed_header_values(rules);
                    }
                }
            }
            json!({
                "route": route_config, "listening": listening, "security_group_id": bindings.get(&path),
                "health": health_json(health, waiting), "members": members,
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
        "listener_mode": "on_demand",
    })))
}

pub(super) fn health_json(health: HealthSnapshot, waiting: bool) -> Value {
    if waiting {
        // 端口授权已失效时不能沿用前一轮检查的耗时或恢复进度。
        return json!({
            "status":"waiting_for_listener", "checked_at_ms":null, "latency_ms":null,
            "consecutive_failures":0, "consecutive_successes":0, "reason":null, "http_status":null,
        });
    }
    json!(health)
}

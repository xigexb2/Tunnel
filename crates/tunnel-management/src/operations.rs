//! 访问者运维和代理诊断只返回当前账号有权限查看的资源。

use crate::{Api, auth, failure};
use axum::{Extension, Json, Router, extract::State as AppState, http::HeaderMap, routing::get};
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;

mod link_diagnostics;
mod visitors;
pub(crate) use visitors::visitor_port_error;

pub(super) fn router() -> Router<Arc<State>> {
    visitors::router()
        .route("/api/v1/proxy-diagnostics", get(diagnostics))
        .route(
            "/api/v1/proxy-diagnostics/link",
            get(link_diagnostics::inspect).post(link_diagnostics::probe),
        )
}

async fn diagnostics(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    let owner = &account.username;
    let (mut mappings, native_mappings, allowed, public_routes, endpoint_nodes) = tokio::try_join!(
        state.db.mappings(owner),
        state.db.native_mappings(owner),
        state.db.visitor_access_counts(owner),
        state.db.public_routes(owner),
        state.db.endpoint_nodes(),
    )
    .map_err(failure)?;
    let endpoint_nodes = state.endpoint_runtime_nodes(endpoint_nodes).await;
    mappings.extend(native_mappings);
    let metrics: HashMap<_, _> = state.route_metrics(owner).await.into_iter().collect();
    let providers: HashMap<_, _> = {
        let controls = state.controls.lock().await;
        mappings
            .iter()
            .filter_map(|mapping| {
                controls
                    .get(&mapping.provider)
                    .map(|control| (mapping.provider.clone(), (control.udp_session, control.p2p)))
            })
            .collect()
    };

    let mut result = Vec::<Value>::with_capacity(mappings.len());
    let native_loopback = native
        .config()
        .is_some_and(|config| config.ip.is_loopback());
    for mapping in mappings {
        let listening = match mapping.port {
            Some(_) => native.listening(owner, &mapping.path).await,
            None => mapping.enabled,
        };
        let provider = if mapping.provider == tunnel_storage::SERVER_PROVIDER {
            Some(&(true, false))
        } else {
            providers.get(&mapping.provider)
        };
        let visitors = allowed.get(&mapping.path).copied().unwrap_or_default();
        let statistics = metrics.get(&mapping.path);
        let (status, detail) = match (mapping.enabled, listening, provider) {
            (false, _, _) => ("disabled", "映射已停用"),
            (true, false, _) => (
                "listen_unavailable",
                "公网监听未就绪，请检查端口占用与入口配置",
            ),
            (true, true, None) => ("provider_offline", "提供端的控制连接未上线"),
            (true, true, Some((false, _)))
                if (mapping.kind == "udp" && mapping.port.is_some()) || mapping.kind == "sudp" =>
            {
                ("provider_unsupported", "此映射需要提供端支持多报文会话")
            }
            (true, true, Some(_)) if mapping.port.is_none() && visitors == 0 => {
                ("visitor_required", "该映射暂无启用的访问者")
            }
            (true, true, Some(_)) if statistics.is_some_and(|m| m.p2p.active > 0) => {
                ("active", "有活跃的 XTCP 直连会话")
            }
            (true, true, Some(_)) if statistics.is_some_and(|m| m.active > 0) => {
                ("active", "有活跃转发会话")
            }
            (true, true, Some(_)) if statistics.is_some_and(|m| m.failed > 0) => (
                "past_failures",
                "曾发生工作连接失败，请检查目标地址和提供端日志",
            ),
            (true, true, Some(_)) => ("ready", "入口与提供端已就绪"),
        };
        let p2p = (mapping.kind == "xtcp").then(|| {
            let metrics = statistics.map(|metrics| metrics.p2p).unwrap_or_default();
            let last_failure = metrics.last_failure;
            json!({
                "enabled": state.p2p_enabled.load(std::sync::atomic::Ordering::Relaxed),
                "provider_ready": provider.is_some_and(|(_, p2p)| *p2p),
                "active": metrics.active,
                "established": metrics.established.to_string(),
                "failed": metrics.failed.to_string(),
                "fallback": metrics.fallback.to_string(),
                "client_cooldown_relay": metrics.client_cooldown_relay.to_string(),
                "client_retry_budget_relay": metrics.client_retry_budget_relay.to_string(),
                "direct_to_relay": metrics.direct_to_relay.to_string(),
                "relay_to_direct": metrics.relay_to_direct.to_string(),
                "last_path": metrics.last_path.map(|path| path.code()),
                "last_failure": last_failure.map(|failure| failure.stage.code()),
                "last_failure_detail": last_failure.and_then(|failure| failure.stage.detail()),
                "last_failure_ms": last_failure.map(|failure| failure.elapsed_ms),
                "last_failure_probe": last_failure.and_then(|failure| failure.probe).map(|probe| {
                    json!({ "visitor": probe.visitor.code(), "provider": probe.provider.code() })
                }),
            })
        });
        let loopback_detail =
            (mapping.enabled && mapping.port.is_some() && listening && native_loopback)
                .then(|| format!("{detail}。入口仅监听回环地址"));
        result.push(json!({
            "path": mapping.path, "label": mapping.label, "protocol": mapping.kind,
            "port": mapping.port, "provider": mapping.provider, "target": mapping.target,
            "visitor_count": if mapping.port.is_some() { None } else { Some(visitors) },
            "state": status, "detail": loopback_detail.as_deref().unwrap_or(detail),
            "active": statistics.map_or(0, |m| m.active),
            "established": statistics.map_or(0, |m| m.established).to_string(),
            "failed": statistics.map_or(0, |m| m.failed).to_string(),
            "p2p": p2p,
            "bandwidth": {
                "supported": mapping.kind != "xtcp",
                "limits": statistics.map(|metrics| metrics.bandwidth).unwrap_or_default(),
            },
        }));
    }
    result.sort_unstable_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));

    // 仅返回当前账号公网路由明确引用的入口节点，避免诊断接口泄露其他账号的节点目录。
    let mut routes_by_endpoint: HashMap<String, Vec<Value>> = HashMap::new();
    for route in &public_routes {
        let endpoint_ids = if route.config.ingress_endpoints.is_empty() {
            route
                .config
                .ingress_endpoint
                .iter()
                .cloned()
                .collect::<Vec<_>>()
        } else {
            route.config.ingress_endpoints.clone()
        };
        for endpoint_id in endpoint_ids {
            routes_by_endpoint
                .entry(endpoint_id)
                .or_default()
                .push(json!({
                    "id": route.id,
                    "label": route.config.label,
                    "host": route.config.host,
                    "kind": route.config.kind.name(),
                    "enabled": route.config.enabled,
                }));
        }
    }
    let referenced_endpoints: std::collections::HashSet<String> =
        routes_by_endpoint.keys().cloned().collect();
    let mut found_endpoints = std::collections::HashSet::new();
    let mut endpoints = endpoint_nodes
        .into_iter()
        .filter(|endpoint| referenced_endpoints.contains(&endpoint.id))
        .map(|endpoint| {
            found_endpoints.insert(endpoint.id.clone());
            let routes = routes_by_endpoint.remove(&endpoint.id).unwrap_or_default();
            json!({
                "id": endpoint.id,
                "name": endpoint.name,
                "address": endpoint.address,
                "enabled": endpoint.enabled,
                "status": endpoint.status,
                "active_listeners": endpoint.active_listeners,
                "active_connections": endpoint.active_connections,
                // Endpoint 当前登记表没有流量上报字段，明确返回空值，避免把未采集伪装成零流量。
                "bytes_up": null,
                "bytes_down": null,
                "capabilities": endpoint.capabilities,
                "routes": routes,
                "reason": if !endpoint.enabled { "节点已停用" } else if endpoint.status == "offline" {
                    "节点未连接服务端，公网入口不可用"
                } else {
                    "节点已连接服务端"
                },
                "traffic_reported": false,
            })
        })
        .collect::<Vec<_>>();
    // 配置引用已被删除或未完成登记时仍返回明确诊断，避免页面把问题误显示成“无端点”。
    for endpoint_id in referenced_endpoints.difference(&found_endpoints) {
        endpoints.push(json!({
            "id": endpoint_id,
            "name": "未知端点",
            "address": "—",
            "enabled": false,
            "status": "missing",
            "active_listeners": 0,
            "active_connections": 0,
            "bytes_up": null,
            "bytes_down": null,
            "capabilities": [],
            "routes": routes_by_endpoint.remove(endpoint_id).unwrap_or_default(),
            "reason": "公网路由引用的 Endpoint 登记不存在",
            "traffic_reported": false,
        }));
    }
    Ok(Json(json!({ "mappings": result, "endpoints": endpoints })))
}

#![forbid(unsafe_code)]

//! 管理端点仅绑定本机，使用 HttpOnly 会话和写入来源隔离

use anyhow::Result;
use axum::{
    Extension, Json, Router,
    extract::State as AppState,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, get_service, patch, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
};
use tower_http::{
    services::{ServeDir, ServeFile},
    set_header::SetResponseHeaderLayer,
};
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;
use tunnel_storage as store;

mod account_access;
mod accounts;
mod bandwidth;
mod client_ip;
mod credential_input;
pub use client_ip::{ClientIp, TrustedAdminProxies};
mod device_extensions;
mod device_rotation;
mod events;
mod gateway_rotation;
mod login_captcha;
mod login_ip_bans;
mod login_security;
pub use login_ip_bans::LoginIpBans;
mod notifications;
mod openapi;
pub use gateway_rotation::{
    GatewayRotation, ManagedMaterialPublisher, ManagedReplacement, MaterialRotation,
    RotationAuthorization,
};
pub use openapi::openapi_document;
mod operation_history;
pub use operation_history::{
    Journal, flush as flush_history, initialize as initialize_history, run as run_history,
};
mod mappings;
mod native_backends;
mod operations;
pub use operations::PortPublication;
mod private_access;
mod projects;
mod protocol_catalog;
mod public_ingress;
mod resources;
mod role_permissions;
pub use role_permissions::RolePermissions;
mod security_policy;
mod ssh_grants;
pub use accounts::{AdminCookiePolicy, hash};
use accounts::{accounts, auth, change_password, create_account, login, logout, profile};
pub use mappings::lifecycle::run as run_mapping_changes;
use mappings::{create_mapping, delete_mapping, mappings, toggle, update_mapping};
pub use public_ingress::configuration::recover_public_configuration;
pub use security_policy::{SecurityPolicy, SecurityPolicyDocument, SecuritySettings};

// 与控制台的 History 页面地址对应，未注册的路径继续由静态服务处理
const CONSOLE_PATHS: &[&str] = &[
    "/console/overview",
    "/console/mappings",
    "/console/public",
    "/console/visitors",
    "/console/devices",
    "/console/rotation",
    "/console/ports",
    "/console/security",
    "/console/security-management",
    "/console/protocols",
    "/console/diagnostics",
    "/console/traffic",
    "/console/audit",
    "/console/configuration-history",
    "/console/jobs",
    "/console/notifications",
    "/console/accounts",
];

pub fn router(state: Arc<State>, native: Arc<NativeIngress>, web: PathBuf) -> Router {
    let credentials = Arc::new(credential_input::Challenges::new(Arc::clone(&state)));
    let index = get_service(ServeFile::new(web.join("index.html")));
    let mut router = Router::new()
        .route("/console", index.clone())
        .route("/console/", index.clone());
    for path in CONSOLE_PATHS {
        router = router
            .route(path, index.clone())
            .route(&format!("{path}/"), index.clone());
    }
    let router = router
        .route("/api/v1/login", post(login))
        .merge(credential_input::router(Arc::clone(&credentials)))
        .route("/api/v1/logout", post(logout))
        .merge(login_captcha::router())
        .merge(login_security::router())
        .route("/api/v1/me", get(profile))
        .route("/api/v1/accounts", get(accounts).post(create_account))
        .merge(account_access::router())
        .route("/api/v1/status", get(status))
        .merge(events::router())
        .route("/api/v1/openapi.json", get(openapi::document))
        .route("/api/v1/devices", get(devices).post(invite))
        .route(
            "/api/v1/devices/{id}",
            axum::routing::delete(account_access::delete_device),
        )
        .merge(device_rotation::router())
        .merge(device_extensions::router())
        .route("/api/v1/mappings", get(mappings).post(create_mapping))
        .route(
            "/api/v1/mappings/{*path}",
            patch(toggle).put(update_mapping).delete(delete_mapping),
        )
        .merge(mappings::plan::router())
        .merge(mappings::lifecycle::router())
        .merge(bandwidth::router())
        .merge(mappings::quota::router())
        .merge(native_backends::router())
        .route("/api/v1/password", post(change_password))
        .merge(resources::router())
        .merge(notifications::router())
        .merge(gateway_rotation::router())
        .merge(operations::router())
        .merge(private_access::router())
        .merge(protocol_catalog::router())
        .merge(projects::router())
        .merge(public_ingress::router())
        .merge(operation_history::routes())
        .merge(ssh_grants::router());
    role_permissions::attach(router, state.clone())
        .fallback_service(ServeDir::new(web))
        .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL, HeaderValue::from_static("no-store")))
        .layer(SetResponseHeaderLayer::overriding(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")))
        .layer(SetResponseHeaderLayer::overriding(header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")))
        .layer(Extension(login_captcha::LoginCaptcha::default()))
        .layer(Extension(native))
        .layer(Extension(credentials))
        .with_state(state)
}

#[derive(Deserialize)]
struct Invite {
    label: String,
    role: String,
}

type Api = std::result::Result<Json<Value>, ApiError>;
struct ApiError(StatusCode, &'static str);
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let code = match self.0 {
            StatusCode::BAD_REQUEST => "invalid_request",
            StatusCode::UNAUTHORIZED if self.1 == login_captcha::REQUIRED_MESSAGE => {
                "captcha_required"
            }
            StatusCode::UNAUTHORIZED => "authentication_required",
            StatusCode::FORBIDDEN => "forbidden",
            StatusCode::NOT_FOUND => "not_found",
            StatusCode::CONFLICT => "conflict",
            StatusCode::UNPROCESSABLE_ENTITY => "unprocessable",
            StatusCode::TOO_MANY_REQUESTS => "rate_limited",
            StatusCode::SERVICE_UNAVAILABLE => "unavailable",
            status if status.is_server_error() => "internal_error",
            _ => "request_failed",
        };
        let trace_id = uuid::Uuid::new_v4();
        tracing::debug!(%trace_id, %code, status = %self.0, "管理请求返回错误");
        let body = json!({"error": self.1, "code": code, "trace_id": trace_id, "field_errors": {}});
        (self.0, Json(body)).into_response()
    }
}
fn failure(error: impl std::fmt::Display) -> ApiError {
    tracing::debug!(%error, "管理操作失败");
    ApiError(StatusCode::BAD_REQUEST, "操作失败，检查输入或现有记录")
}

fn write_guard(headers: &HeaderMap) -> Result<(), ApiError> {
    if headers.get("x-xigexb-request").is_some_and(|v| v == "1") {
        return Ok(());
    }
    Err(ApiError(StatusCode::FORBIDDEN, "请求缺少安全校验"))
}

async fn status(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let devices = state.db.devices(&account.username).await.map_err(failure)?;
    let controls = state.controls.lock().await;
    let online = devices
        .iter()
        .filter(|device| controls.contains_key(&device.id))
        .count();
    let latest_work = devices
        .iter()
        .filter_map(|device| controls.get(&device.id)?.work_latency.latest())
        .min_by_key(|sample| sample.age());
    drop(controls);
    let traffic = state.traffic(&account.username).await;
    let route_metrics: serde_json::Map<String, Value> = state
        .route_metrics(&account.username)
        .await
        .into_iter()
        .map(|(path, metrics)| {
            (
                path,
                json!({
                    "active": metrics.active,
                    "established": metrics.established.to_string(),
                    "failed": metrics.failed.to_string(),
                    "upload": metrics.bytes_up.to_string(),
                    "download": metrics.bytes_down.to_string(),
                    "datagrams_up": metrics.datagrams_up.to_string(),
                    "datagrams_down": metrics.datagrams_down.to_string(),
                }),
            )
        })
        .collect();
    let native_config = native.config().map(|config| {
        json!({
            "address": config.ip,
            "ports": config.ports.iter().map(|range| [*range.start(), *range.end()]).collect::<Vec<_>>(),
            "max_ports_per_provider": config.max_ports_per_provider,
        })
    });
    Ok(Json(json!({
        "online": online,
        "work_latency": latest_work.map(|sample| json!({
            "milliseconds": sample.elapsed.as_secs_f64() * 1000.0,
            "age_ms": sample.age().as_millis() as u64,
        })),
        "native": native_config,
        "route_metrics": route_metrics,
        "upload": traffic.bytes_up.load(Ordering::Relaxed).to_string(),
        "download": traffic.bytes_down.load(Ordering::Relaxed).to_string(),
        "udp_active": traffic.udp_active.load(Ordering::Relaxed),
        "datagrams_up": traffic.datagrams_up.load(Ordering::Relaxed).to_string(),
        "datagrams_down": traffic.datagrams_down.load(Ordering::Relaxed).to_string(),
    })))
}

async fn devices(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let rows = state.db.devices(&account.username).await.map_err(failure)?;
    let online = state.controls.lock().await;
    let response: Vec<_> = rows
        .into_iter()
        .map(|device| {
            let active = online.get(&device.id);
            let relays = active.and_then(|control| control.relay_protocols);
            json!({
                "id": device.id,
                "label": device.label,
                "role": device.role,
                "rotate": device.rotate != 0,
                "online": active.is_some(),
                "certificate": active.map(|control| &control.certificate),
                "peer_generation": active.map(|control| control.peer_generation),
                "control_heartbeat_secs": active.and_then(|control| control.heartbeat_secs),
                "profile": active.and_then(|control| control.profile.as_deref()),
                "capabilities": active.map(|control| json!({
                    "udp_session": control.udp_session,
                    "proxy_protocol": control.proxy_protocol,
                    "p2p": control.p2p && state.p2p_enabled.load(Ordering::Relaxed),
                    "config_snapshot": control.snapshots.is_some(),
                })),
                "relay_protocols": relays.into_iter().flat_map(|protocols| protocols.iter())
                    .filter(|protocol| state.relay_protocols.contains(*protocol)).collect::<Vec<_>>(),
                "default_relay_protocol": relays.map(|protocols| protocols.default_protocol())
                    .filter(|protocol| state.relay_protocols.contains(*protocol)),
                "default_relay_compression": active.and_then(|control| control.relay_compression),
            })
        })
        .collect();
    Ok(Json(json!(response)))
}

async fn invite(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<Invite>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let (id, token) = store::invite(&state.db, &account.username, &input.label, &input.role)
        .await
        .map_err(failure)?;
    Ok(Json(json!({"id":id,"token":token})))
}

#![forbid(unsafe_code)]
#![recursion_limit = "256"]

//! 组装管理 API 与控制台静态资源，管理授权使用 HttpOnly 会话

use anyhow::Result;
use axum::{
    Extension, Json, Router,
    extract::Request,
    extract::State as AppState,
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, patch, post},
};
use serde_json::{Value, json};
use std::sync::{Arc, atomic::Ordering};
use tower_http::set_header::SetResponseHeaderLayer;
use tunnel_authorization::Permission;
use tunnel_gateway::NativeIngress;
use tunnel_session::State;

mod account_access;
mod accounts;
pub mod acme;
mod activity;
mod appearance;
mod availability;
pub use appearance::Appearance;
pub use availability::run_timeline_sampler;
pub mod backup;
mod bandwidth;
mod client_deployment;
mod client_ip;
mod client_public_endpoints;
pub use client_public_endpoints::ClientPublicEndpoints;
mod client_registry;
pub use client_registry::mqtt_profiles::{MqttProfile, MqttProfiles};
pub mod compat_clients;
mod console_static;
pub use client_ip::ClientIp;
pub use console_static::ConsoleAsset;
mod download_proxy;
mod endpoints;
mod events;
mod firewall;
#[path = "client_registry/frp_proxies.rs"]
mod frp_proxies;
mod gateway_rotation;
mod geox;
mod health;
pub use download_proxy::{AcmeProxy, DownloadProxies};
mod login_captcha;
mod login_ip_bans;
mod login_security;
#[path = "mqtt/deployment.rs"]
mod mqtt_deployment;
pub use login_ip_bans::LoginIpBans;
pub use mqtt_deployment::MqttDeploymentProfiles;
mod notifications;
mod openapi;
pub use gateway_rotation::{
    GatewayRotation, ManagedMaterialPublisher, ManagedReplacement, MaterialRotation,
};
pub use openapi::openapi_document;
mod operation_history;
pub use operation_history::{
    flush as flush_history, initialize as initialize_history, run as run_history,
};
mod mappings;
mod native_backends;
mod operations;
mod private_access;
mod protocol_catalog;
mod public_ingress;
mod resources;
mod role_permissions;
#[path = "monitoring/runtime/mod.rs"]
mod runtime_monitor;
pub use role_permissions::RolePermissions;
mod ddns;
mod security_policy;
mod system_logs;
mod system_release;
mod waf;
mod waf_middleware;
pub use waf::restore_waf_policy;
pub use waf_middleware::apply_management_layer;
mod webterminal;
pub use accounts::{AdminCookiePolicy, hash};
use accounts::{
    accounts, auth, change_password, create_account, credential_input, login, logout, profile,
    ssh_grants,
};
use client_registry::{extensions as device_extensions, rotation as device_rotation};
pub use mappings::{VisitorGateway, lifecycle::run as run_mapping_changes};
use mappings::{
    create_mapping, create_visitor_mapping, delete_mapping, mappings, toggle, update_mapping,
};
pub use public_ingress::configuration::recover_public_configuration;
pub use resources::port_probe::PortPoolProbe;
pub use security_policy::{SecurityPolicy, SecurityPolicyDocument, SecuritySettings};

/// 列表与管理 API 契约共用默认页长，显式请求的页长由各入口校验。
const DEFAULT_PAGE_SIZE: u8 = 10;

fn list_page_size<T: From<u8>>(requested: Option<T>) -> T {
    requested.unwrap_or_else(|| T::from(DEFAULT_PAGE_SIZE))
}

/// 注册管理路由并挂载账号授权和请求观测，监听地址及来源识别由调用方配置
pub fn router(
    state: Arc<State>,
    native: Arc<NativeIngress>,
    assets: &'static [ConsoleAsset],
    console_paths: &[&str],
) -> Router {
    let credentials = Arc::new(credential_input::Challenges::new(Arc::clone(&state)));
    let index = get(move |method: Method| async move {
        console_static::response(assets, method, "/index.html")
    });
    let mut router = Router::new()
        .route("/console", index.clone())
        .route("/console/", index.clone());
    for path in console_paths {
        router = router
            .route(path, index.clone())
            .route(&format!("{path}/"), index.clone());
    }
    let router = router
        .route("/api/v1/login", post(login))
        .merge(credential_input::router(Arc::clone(&credentials)))
        .merge(accounts::totp::router())
        .route("/api/v1/logout", post(logout))
        .merge(login_captcha::router())
        .merge(login_security::router())
        .merge(appearance::router())
        .merge(backup::router())
        .merge(geox::router())
        .merge(download_proxy::router())
        .merge(endpoints::router())
        .merge(compat_clients::router())
        .merge(client_deployment::router())
        .merge(mqtt_deployment::resources::router())
        .route("/api/v1/me", get(profile))
        .merge(accounts::target_presets::router())
        .route("/api/v1/accounts", get(accounts).post(create_account))
        .merge(account_access::router())
        .route("/api/v1/status", get(status))
        .merge(events::router())
        .merge(runtime_monitor::route())
        .route("/api/v1/openapi.json", get(openapi::document))
        .route(
            account_access::device_keys::CREATE_PATH,
            get(client_registry::list)
                .post(account_access::device_keys::create)
                .layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route("/api/v1/clients/options", get(client_registry::options))
        .route("/api/v1/clients/types", get(client_registry::types::list))
        .route(
            "/api/v1/mqtt-profiles",
            get(client_registry::mqtt_profiles::list),
        )
        .route(
            account_access::device_keys::KEY_PATH,
            post(account_access::device_keys::reveal)
                .put(account_access::device_keys::replace)
                .layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route(
            account_access::device_keys::CLIENT_PATH,
            axum::routing::delete(account_access::delete_device)
                .patch(account_access::device_keys::rename)
                .layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .merge(device_rotation::router())
        .merge(device_extensions::router())
        .merge(frp_proxies::router())
        .route("/api/v1/mappings", get(mappings).post(create_mapping))
        .route("/api/v1/visitor-mappings", post(create_visitor_mapping))
        .route(
            "/api/v1/mappings/{*path}",
            patch(toggle).put(update_mapping).delete(delete_mapping),
        )
        .merge(mappings::plan::router())
        .merge(mappings::active_links())
        .merge(mappings::lifecycle::router())
        .merge(bandwidth::router())
        .merge(mappings::quota::router())
        .merge(mappings::connection_quota::router())
        .merge(mappings::failover::router())
        .merge(native_backends::router())
        .route("/api/v1/password", post(change_password))
        .merge(resources::router())
        .merge(notifications::router())
        .merge(gateway_rotation::router())
        .merge(operations::router())
        .merge(private_access::router())
        .merge(protocol_catalog::router())
        .merge(acme::router())
        .merge(public_ingress::router())
        .merge(operation_history::routes())
        .merge(activity::router())
        .merge(availability::router())
        .merge(ssh_grants::router())
        .merge(system_logs::router())
        .merge(system_release::router())
        .merge(ddns::router());
    let router = router.merge(firewall::router());
    let router = router.merge(webterminal::router());
    let router = router.merge(waf::router());
    let router = role_permissions::attach(router, state.clone());
    runtime_monitor::attach(router, &state)
        .fallback(move |method: Method, uri: Uri| async move {
            console_static::response(assets, method, uri.path())
        })
        .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL, HeaderValue::from_static("no-store")))
        .layer(SetResponseHeaderLayer::overriding(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")))
        .layer(SetResponseHeaderLayer::if_not_present(header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            audit_write_request,
        ))
        .layer(Extension(login_captcha::LoginCaptcha::default()))
        .layer(Extension(native))
        .layer(Extension(credentials))
        .with_state(state)
}

/// 对管理 API 的所有写请求统一生成审计事件，确保没有遗漏新增接口。
async fn audit_write_request(
    AppState(state): AppState<Arc<State>>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let should_audit = path.starts_with("/api/v1/")
        && matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        )
        && path != "/api/v1/login";
    if !should_audit {
        return next.run(request).await;
    }
    // Endpoint 成功操作由专用事件记录，失败请求仍保留统一审计，避免丢失拒绝原因。
    let endpoint_operation = path == "/api/v1/endpoints"
        || (path.starts_with("/api/v1/endpoints/") && !path.ends_with("/security-group"));
    let actor = accounts::session_account(&state, request.headers())
        .await
        .ok()
        .map(|account| account.username);
    let source = request.extensions().get::<ClientIp>().map(|value| value.0);
    let response = next.run(request).await;
    let action = match method {
        Method::POST => "http_post",
        Method::PUT => "http_put",
        Method::PATCH => "http_patch",
        Method::DELETE => "http_delete",
        _ => "http_write",
    };
    let reason = if response.status().is_success() {
        "success"
    } else {
        "failed"
    };
    if !endpoint_operation || !response.status().is_success() {
        state.history.operation_with_source(
            actor.as_deref().unwrap_or(""),
            &path,
            action,
            reason,
            source,
        );
    }
    response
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
            StatusCode::UNAUTHORIZED if self.1 == login_captcha::TWO_FACTOR_MESSAGE => {
                "two_factor_required"
            }
            StatusCode::UNAUTHORIZED => "authentication_required",
            StatusCode::FORBIDDEN => "forbidden",
            StatusCode::NOT_FOUND => "not_found",
            StatusCode::CONFLICT => "conflict",
            StatusCode::PRECONDITION_REQUIRED => "password_confirmation_required",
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

/// 要求控制台写请求声明自定义请求头，调用方还须检查会话及操作授权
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
    let devices = state.db.clients(&account.username).await.map_err(failure)?;
    // Endpoint 登记表是全局资源，在线统计必须先取得其受控身份集合。
    // 仅凭控制连接自声明的 Endpoint profile 不能把未登记设备算作在线。
    let endpoint_nodes = state.db.endpoint_nodes().await.map_err(failure)?;
    let compatible = state.compat_online.snapshot();
    let controls = state.controls.lock().await;
    let online = devices
        .iter()
        .filter(|device| controls.contains_key(&device.id) || compatible.contains(&device.id))
        .count();
    let latest_work = devices
        .iter()
        .filter_map(|device| controls.get(&device.id)?.work_latency.latest())
        .min_by_key(|sample| sample.age());
    // 当前注册表 ID 尚未由服务端下发给 Endpoint 设备之外的控制连接映射。
    // 因此只有控制连接 key 与登记 ID 精确相同且节点已启用时才计为在线，
    // 避免任意自声明 profile 污染运行概览。
    let endpoint_online = endpoint_nodes
        .iter()
        .filter(|node| {
            node.enabled
                && controls.get(&node.id).is_some_and(|control| {
                    control
                        .profile
                        .as_deref()
                        .is_some_and(tunnel_protocol::device_profile::DeviceProfile::is_endpoint)
                })
        })
        .count();
    drop(controls);
    let traffic = state.traffic(&account.username).await;
    // Endpoint 注册表是全局入口资源，在线状态只依据已认证的 Endpoint 控制连接。
    // 当前 Endpoint 数据面尚未接入独立计量，因此明确返回不可用和零值，避免把服务端中继流量重复归入 Endpoint。
    let endpoint_total = endpoint_nodes.len();
    let endpoint_disabled = endpoint_nodes.iter().filter(|node| !node.enabled).count();
    let endpoint_offline = endpoint_total
        .saturating_sub(endpoint_disabled)
        .saturating_sub(endpoint_online);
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
        "endpoint": {
            "total": endpoint_total,
            "online": endpoint_online,
            "offline": endpoint_offline,
            "disabled": endpoint_disabled,
            "upload": "0",
            "download": "0",
            "traffic_available": false,
        },
    })))
}

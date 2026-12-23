//! WAF 策略、入口开关和管理 Web 请求检查。

use crate::{Api, ApiError, auth, write_guard};
use anyhow::Context;
use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{ConnectInfo, State as AppState},
    http::{HeaderMap, Request, StatusCode, Version, header::HeaderValue},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;
use serde_json::json;
use std::{
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
};
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_waf::{
    Decision, Engine, Header, Limits, Request as WafRequest, Response as WafResponse, WafMode,
    WafPolicy, WafRuntimePolicy,
};

const WAF_RUNTIME_NAMESPACE: &str = "tunnel_waf";
const WAF_POLICY_RUNTIME_KEY: &str = "policy";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    mode: WafMode,
    limits: Limits,
    seclang: String,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    management_enabled: Option<bool>,
}

pub(super) fn router() -> Router<Arc<State>> {
    Router::new().route("/api/v1/waf/policy", get(read).put(update))
}

/// 在管理台 TCP 和 HTTP/3 路由前挂载 WAF。策略开关关闭时完全跳过读写体。
pub fn apply_management_layer(router: Router, state: Arc<State>) -> Router {
    router.layer(middleware::from_fn(
        move |request: Request<Body>, next: Next| {
            let state = Arc::clone(&state);
            async move { inspect_management_request(state, request, next).await }
        },
    ))
}

async fn read(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let _account = auth(&state, &headers, Permission::Read).await?;
    let enabled = state.waf_enabled.load(Ordering::Acquire);
    let management_enabled = state.management_waf_enabled.load(Ordering::Acquire);
    let policy = state.waf.read().await.clone();
    Ok(Json(json_policy(policy, enabled, management_enabled)))
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<Input>,
) -> Api {
    write_guard(&headers)?;
    let _account = auth(&state, &headers, Permission::Configure).await?;
    let has_policy = state.waf.read().await.is_some();
    let enabled = input.enabled.unwrap_or(if has_policy {
        state.waf_enabled.load(Ordering::Acquire)
    } else {
        true
    });
    let management_enabled = input
        .management_enabled
        .unwrap_or_else(|| state.management_waf_enabled.load(Ordering::Acquire));
    let mode = input.mode;
    let limits = input.limits.clone();
    let seclang = input.seclang.clone();
    let engine = match state.waf_data_dir.as_deref() {
        Some(data_dir) => {
            Engine::new_with_data_dir(mode, limits.clone(), seclang.clone(), data_dir)
        }
        None => Engine::new(mode, limits.clone(), seclang.clone()),
    }
    .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "WAF 策略无效"))?;
    let policy = WafRuntimePolicy {
        enabled,
        management_enabled,
        policy: WafPolicy {
            mode,
            limits,
            seclang,
        },
    };
    let encoded = serde_json::to_vec(&policy).map_err(|error| {
        tracing::error!(%error, "WAF 策略编码失败");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "WAF 策略持久化失败")
    })?;
    // 持有同一把写锁串行化数据库和内存替换，避免并发更新后开关与规则代次不一致。
    let mut current = state.waf.write().await;
    state
        .db
        .set_runtime_value(WAF_RUNTIME_NAMESPACE, WAF_POLICY_RUNTIME_KEY, &encoded)
        .await
        .map_err(|error| {
            tracing::error!(%error, "WAF 策略写入运行状态失败");
            ApiError(StatusCode::INTERNAL_SERVER_ERROR, "WAF 策略持久化失败")
        })?;
    *current = Some(Arc::new(engine));
    state.waf_enabled.store(enabled, Ordering::Release);
    state
        .management_waf_enabled
        .store(management_enabled, Ordering::Release);
    state
        .history
        .operation("system", "/waf/policy", "waf_policy_saved", "success");
    Ok(Json(json_policy(
        current.clone(),
        enabled,
        management_enabled,
    )))
}

/// 从运行状态恢复已保存的 WAF 策略。
///
/// 旧版本只保存 mode、limits、seclang。缺失的 enabled 按旧行为恢复为 true，
/// 管理台开关按安全默认值 false 处理。
pub async fn restore_waf_policy(state: &Arc<State>) -> anyhow::Result<()> {
    let Some(encoded) = state
        .db
        .runtime_value(WAF_RUNTIME_NAMESPACE, WAF_POLICY_RUNTIME_KEY)
        .await?
    else {
        return Ok(());
    };
    let policy: WafRuntimePolicy =
        serde_json::from_slice(&encoded).context("解析持久化 WAF 策略失败")?;
    let engine = match state.waf_data_dir.as_deref() {
        Some(data_dir) => Engine::new_with_data_dir(
            policy.policy.mode,
            policy.policy.limits.clone(),
            policy.policy.seclang.clone(),
            data_dir,
        ),
        None => Engine::new(
            policy.policy.mode,
            policy.policy.limits.clone(),
            policy.policy.seclang.clone(),
        ),
    }
    .context("重新编译持久化 WAF 策略失败")?;
    *state.waf.write().await = Some(Arc::new(engine));
    state.waf_enabled.store(policy.enabled, Ordering::Release);
    state
        .management_waf_enabled
        .store(policy.management_enabled, Ordering::Release);
    Ok(())
}

fn json_policy(
    engine: Option<Arc<Engine>>,
    enabled: bool,
    management_enabled: bool,
) -> serde_json::Value {
    engine.map_or_else(
        || json!({"enabled": false, "management_enabled": false}),
        |engine| {
            json!({
                "enabled": enabled,
                "management_enabled": management_enabled,
                "mode": engine.mode(),
                "limits": engine.limits(),
                "seclang": engine.seclang()
            })
        },
    )
}

async fn inspect_management_request(
    state: Arc<State>,
    request: Request<Body>,
    next: Next,
) -> Response {
    // 策略更新接口始终保留，避免一条误写规则把管理员锁在无法关闭 WAF 的状态。
    if request.uri().path() == "/api/v1/waf/policy"
        || !state.management_waf_enabled.load(Ordering::Acquire)
    {
        return next.run(request).await;
    }
    let Some(engine) = state.waf.read().await.clone() else {
        return next.run(request).await;
    };
    let max_body = engine.limits().max_body_bytes;
    let (parts, body) = request.into_parts();
    let body = match to_bytes(body, max_body).await {
        Ok(body) => body,
        Err(error) => {
            tracing::debug!(%error, "管理 Web WAF 请求体超过预算");
            return (StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response();
        }
    };
    let context = RequestContext::new(&parts, body.clone());
    match inspect_request(&engine, &context) {
        Ok(Decision::Block(findings)) => {
            tracing::warn!(findings = ?findings, path = %parts.uri.path(), "WAF 已阻断管理请求");
            return StatusCode::FORBIDDEN.into_response();
        }
        Ok(Decision::Detect(findings)) => {
            tracing::info!(findings = ?findings, path = %parts.uri.path(), "WAF 检测到管理请求风险");
        }
        Ok(Decision::Allow) => {}
        Err(error) => {
            tracing::error!(%error, path = %parts.uri.path(), "管理请求 WAF 检查失败");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    }
    let request = Request::from_parts(parts, Body::from(body));
    let response = next.run(request).await;
    inspect_management_response(&engine, &context, response).await
}

async fn inspect_management_response(
    engine: &Engine,
    context: &RequestContext,
    response: Response,
) -> Response {
    let (parts, body) = response.into_parts();
    let body = match to_bytes(body, engine.limits().max_body_bytes).await {
        Ok(body) => body,
        Err(error) => {
            tracing::debug!(%error, "管理 Web WAF 响应体超过预算");
            return (StatusCode::PAYLOAD_TOO_LARGE, "response body too large").into_response();
        }
    };
    let response_headers = headers(&parts.headers);
    let response_view = WafResponse {
        status: parts.status.as_u16(),
        protocol: "HTTP/1.1",
        headers: &response_headers,
        body: &body,
    };
    let request = context.request(Some(response_view));
    match engine.inspect(request) {
        Ok(Decision::Block(findings)) => {
            tracing::warn!(findings = ?findings, "WAF 已阻断管理响应");
            StatusCode::FORBIDDEN.into_response()
        }
        Ok(Decision::Detect(findings)) => {
            tracing::info!(findings = ?findings, "WAF 检测到管理响应风险");
            Response::from_parts(parts, Body::from(body))
        }
        Ok(Decision::Allow) => Response::from_parts(parts, Body::from(body)),
        Err(error) => {
            tracing::error!(%error, "管理响应 WAF 检查失败");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

struct RequestContext {
    method: String,
    path: String,
    protocol: String,
    headers: Vec<Header>,
    body: Bytes,
    remote_addr: String,
    remote_port: u16,
    server_addr: String,
    server_port: u16,
}

impl RequestContext {
    fn new(parts: &axum::http::request::Parts, body: Bytes) -> Self {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|value| value.0)
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        Self {
            method: parts.method.as_str().to_owned(),
            path: parts.uri.path_and_query().map_or_else(
                || parts.uri.path().to_owned(),
                |value| value.as_str().to_owned(),
            ),
            protocol: version(parts.version),
            headers: headers(&parts.headers),
            body,
            remote_addr: peer.ip().to_string(),
            remote_port: peer.port(),
            server_addr: "0.0.0.0".to_owned(),
            server_port: 0,
        }
    }

    fn request<'a>(&'a self, response: Option<WafResponse<'a>>) -> WafRequest<'a> {
        WafRequest {
            method: &self.method,
            path: &self.path,
            protocol: &self.protocol,
            headers: &self.headers,
            body: &self.body,
            remote_addr: Some(&self.remote_addr),
            remote_port: Some(self.remote_port),
            server_addr: Some(&self.server_addr),
            server_port: Some(self.server_port),
            response,
        }
    }
}

fn inspect_request(engine: &Engine, context: &RequestContext) -> anyhow::Result<Decision> {
    tokio::task::block_in_place(|| engine.inspect(context.request(None)))
}

fn headers(headers: &HeaderMap<HeaderValue>) -> Vec<Header> {
    headers
        .iter()
        .map(|(name, value)| Header {
            name: name.as_str().to_owned(),
            value: String::from_utf8_lossy(value.as_bytes()).into_owned(),
        })
        .collect()
}

fn version(value: Version) -> String {
    match value {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2",
        Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    }
    .to_owned()
}

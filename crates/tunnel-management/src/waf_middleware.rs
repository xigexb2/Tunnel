//! 管理 Web 的 WAF 请求和响应阶段检查。

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::ConnectInfo,
    http::{HeaderMap, Request, StatusCode, Version, header::HeaderValue},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use std::error::Error as StdError;
use std::{net::SocketAddr, sync::Arc};
use tunnel_session::State;
use tunnel_waf::{Decision, Header, Request as WafRequest, Response as WafResponse};

/// 在管理台 TCP 和 HTTP/3 路由前挂载 WAF。
pub fn apply_management_layer(router: Router, state: Arc<State>) -> Router {
    router.layer(middleware::from_fn(
        move |request: Request<Body>, next: Next| {
            let state = Arc::clone(&state);
            async move { inspect_management_request(state, request, next).await }
        },
    ))
}

async fn inspect_management_request(
    state: Arc<State>,
    request: Request<Body>,
    next: Next,
) -> Response {
    // 策略更新接口始终保留，避免错误规则把管理员锁在无法关闭 WAF 的状态。
    if matches!(
        request.uri().path(),
        "/api/v1/waf/policy" | "/api/v1/waf/catalog"
    ) {
        return next.run(request).await;
    }
    let engine = match state.waf_engine_for_management().await {
        Ok(Some(engine)) => engine,
        Ok(None) => return next.run(request).await,
        Err(error) => {
            tracing::error!(%error, "管理 Web WAF 规则编译失败");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let max_body = engine.limits().max_body_bytes;
    let (parts, body) = request.into_parts();
    if content_length_exceeds(&parts.headers, max_body) {
        tracing::debug!(max_body, "管理 Web WAF 请求 Content-Length 超过预算");
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let body = match tokio::time::timeout(engine.limits().timeout(), to_bytes(body, max_body)).await
    {
        Err(_) => {
            tracing::debug!("管理 Web WAF 请求体读取超时");
            return StatusCode::REQUEST_TIMEOUT.into_response();
        }
        Ok(Ok(body)) => body,
        Ok(Err(error)) => {
            let status = body_error_status(&error, StatusCode::BAD_REQUEST);
            tracing::debug!(%error, %status, "管理 Web WAF 请求体读取失败");
            return status.into_response();
        }
    };
    let context = match RequestContext::new(&parts, body.clone()) {
        Ok(context) => context,
        Err(error) => {
            tracing::debug!(%error, path = %parts.uri.path(), "WAF 请求头含有无法安全转换的字节");
            return StatusCode::BAD_REQUEST.into_response();
        }
    };
    let mut session = match tokio::task::block_in_place(|| engine.begin(&context.request(None))) {
        Ok(session) => session,
        Err(error) => {
            tracing::error!(%error, path = %parts.uri.path(), "管理请求 WAF 事务创建失败");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    match tokio::task::block_in_place(|| session.request_decision()) {
        Ok(Decision::Block(findings)) => {
            tracing::warn!(findings = ?findings, path = %parts.uri.path(), "WAF 已阻断管理请求");
            session.abort();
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
    inspect_management_response(&mut session, max_body, engine.limits().timeout(), response).await
}

async fn inspect_management_response(
    session: &mut tunnel_waf::Session<'_>,
    max_body: usize,
    body_timeout: std::time::Duration,
    response: Response,
) -> Response {
    let (parts, body) = response.into_parts();
    let response_headers = match headers(&parts.headers) {
        Ok(headers) => headers,
        Err(error) => {
            tracing::error!(%error, "管理响应头含有无法安全转换的字节");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let response_protocol = version(parts.version);
    if is_streaming_response(parts.status, &parts.headers) {
        // SSE 和升级响应不能等待整个响应结束。这里仍执行响应头阶段，并
        // 以空响应体结束事务，保留原始流供客户端持续读取。
        let response_view = WafResponse {
            status: parts.status.as_u16(),
            protocol: &response_protocol,
            headers: &response_headers,
            body: &[],
        };
        return match tokio::task::block_in_place(|| session.inspect_response(response_view)) {
            Ok(Decision::Block(findings)) => {
                tracing::warn!(findings = ?findings, "WAF 已阻断管理流式响应");
                StatusCode::FORBIDDEN.into_response()
            }
            Ok(Decision::Detect(findings)) => {
                tracing::info!(findings = ?findings, "WAF 检测到管理流式响应风险");
                Response::from_parts(parts, body)
            }
            Ok(Decision::Allow) => Response::from_parts(parts, body),
            Err(error) => {
                tracing::error!(%error, "管理流式响应 WAF 检查失败");
                StatusCode::SERVICE_UNAVAILABLE.into_response()
            }
        };
    }
    if content_length_exceeds(&parts.headers, max_body) {
        tracing::debug!(max_body, "管理 Web WAF 响应 Content-Length 超过预算");
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    // 有限响应体才进入 response body phase。读取设有总超时和大小上限，
    // 保证恶意大响应不会无限占用内存或请求任务。
    let body = match tokio::time::timeout(body_timeout, to_bytes(body, max_body)).await {
        Err(_) => {
            tracing::debug!("管理 Web WAF 响应体读取超时");
            return StatusCode::GATEWAY_TIMEOUT.into_response();
        }
        Ok(Ok(body)) => body,
        Ok(Err(error)) => {
            let status = body_error_status(&error, StatusCode::BAD_GATEWAY);
            tracing::debug!(%error, %status, "管理 Web WAF 响应体读取失败");
            return status.into_response();
        }
    };
    let response_view = WafResponse {
        status: parts.status.as_u16(),
        protocol: &response_protocol,
        headers: &response_headers,
        body: &body,
    };
    match tokio::task::block_in_place(|| session.inspect_response(response_view)) {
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

fn is_streaming_response(status: StatusCode, headers: &HeaderMap<HeaderValue>) -> bool {
    if status == StatusCode::SWITCHING_PROTOCOLS {
        return true;
    }
    headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/event-stream"))
}

fn content_length_exceeds(headers: &HeaderMap<HeaderValue>, max_body: usize) -> bool {
    headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .is_some_and(|length| length > max_body as u64)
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
    fn new(parts: &axum::http::request::Parts, body: Bytes) -> anyhow::Result<Self> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|value| value.0)
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        Ok(Self {
            method: parts.method.as_str().to_owned(),
            path: parts.uri.path_and_query().map_or_else(
                || parts.uri.path().to_owned(),
                |value| value.as_str().to_owned(),
            ),
            protocol: version(parts.version),
            headers: headers(&parts.headers)?,
            body,
            remote_addr: peer.ip().to_string(),
            remote_port: peer.port(),
            server_addr: "0.0.0.0".to_owned(),
            server_port: 0,
        })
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

fn headers(headers: &HeaderMap<HeaderValue>) -> anyhow::Result<Vec<Header>> {
    headers
        .iter()
        .map(|(name, value)| {
            let value = std::str::from_utf8(value.as_bytes())
                .map_err(|error| anyhow::anyhow!("HTTP 头部值不是 UTF-8: {error}"))?;
            Ok(Header {
                name: name.as_str().to_owned(),
                value: value.to_owned(),
            })
        })
        .collect()
}

fn body_error_status(error: &axum::Error, read_failure: StatusCode) -> StatusCode {
    if StdError::source(error).is_some_and(|source| source.is::<http_body_util::LengthLimitError>())
    {
        StatusCode::PAYLOAD_TOO_LARGE
    } else {
        read_failure
    }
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

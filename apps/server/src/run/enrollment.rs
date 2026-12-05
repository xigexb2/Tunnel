//! 通过直连管理 HTTP/3 为尚无设备证书的客户端签发身份。

use super::ingress::DirectAdminHttp3;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, FromRequest, Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use std::sync::Arc;
use tokio::time::timeout;
use tunnel_gateway::DeviceEnrollment;
use tunnel_protocol::device_key::{self, Response as ResultBody};
use tunnel_transport::TransportTokenGate;

#[derive(Clone)]
struct Endpoint {
    state: Arc<tunnel_session::State>,
    enrollment: DeviceEnrollment,
}

/// 在独立 HTTP/3 入口挂载设备初始签发端点，应用传输令牌检查
pub(super) fn router(state: Arc<tunnel_session::State>, token: TransportTokenGate) -> Router {
    Router::new()
        .route(device_key::PATH, post(enroll))
        .layer(DefaultBodyLimit::max(device_key::MAX_REQUEST_BYTES))
        .with_state(Endpoint {
            state,
            enrollment: DeviceEnrollment::new(token),
        })
}

async fn enroll(State(endpoint): State<Endpoint>, request: Request) -> Response {
    if request.extensions().get::<DirectAdminHttp3>().is_none() {
        return respond(StatusCode::FORBIDDEN, ResultBody::Rejected);
    }
    if request.uri().query().is_some() {
        return respond(StatusCode::BAD_REQUEST, ResultBody::Rejected);
    }
    let Ok(_permit) = endpoint.enrollment.acquire() else {
        return respond(StatusCode::TOO_MANY_REQUESTS, ResultBody::Rejected);
    };
    let body = timeout(
        DeviceEnrollment::REQUEST_TIMEOUT,
        Json::<device_key::Request>::from_request(request, &()),
    )
    .await;
    let Json(body) = match body {
        Ok(Ok(body)) => body,
        Ok(Err(rejection)) => return respond(rejection.status(), ResultBody::Rejected),
        Err(_) => return respond(StatusCode::REQUEST_TIMEOUT, ResultBody::Rejected),
    };
    match endpoint.enrollment.respond(&endpoint.state, body).await {
        Some(response) => respond(StatusCode::OK, response),
        None => respond(StatusCode::SERVICE_UNAVAILABLE, ResultBody::Rejected),
    }
}

fn respond(status: StatusCode, body: ResultBody) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

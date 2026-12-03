//! 通过受信 HTTPS 入口为尚无设备证书的客户端签发身份。

use super::ingress::DirectAdminTls;
use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, FromRequest, Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use std::{net::SocketAddr, sync::Arc};
use tokio::time::timeout;
use tunnel_gateway::DeviceEnrollment;
use tunnel_management::TrustedAdminProxies;
use tunnel_protocol::device_key::{self, Response as ResultBody};
use tunnel_transport::TransportTokenGate;

#[derive(Clone)]
struct Endpoint {
    state: Arc<tunnel_session::State>,
    enrollment: DeviceEnrollment,
    proxies: TrustedAdminProxies,
}

pub(super) fn router(
    state: Arc<tunnel_session::State>,
    token: TransportTokenGate,
    proxies: TrustedAdminProxies,
) -> Router {
    Router::new()
        .route(device_key::PATH, post(enroll))
        .layer(DefaultBodyLimit::max(DeviceEnrollment::MAX_REQUEST_BYTES))
        .with_state(Endpoint {
            state,
            enrollment: DeviceEnrollment::new(token),
            proxies,
        })
}

async fn enroll(
    State(endpoint): State<Endpoint>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    if request.extensions().get::<DirectAdminTls>().is_none()
        && !endpoint
            .proxies
            .is_trusted_https(peer.ip(), request.headers())
    {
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
    let response = endpoint.enrollment.respond(&endpoint.state, body).await;
    respond(StatusCode::OK, response)
}

fn respond(status: StatusCode, body: ResultBody) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

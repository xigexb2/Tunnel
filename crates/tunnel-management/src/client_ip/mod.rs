//! 从管理 TCP 或 HTTP/3 直连对端识别来源，在路由处理前检查封禁。

use crate::LoginIpBans;
use axum::{
    Extension, Router,
    extract::{ConnectInfo, Request},
    http::{HeaderValue, StatusCode, Version, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy)]
pub struct ClientIp(pub IpAddr);

impl ClientIp {
    pub fn attach(router: Router) -> Router {
        router.layer(middleware::from_fn(identify))
    }
}
const IP_BANNED: StatusCode = match StatusCode::from_u16(444) {
    Ok(status) => status,
    Err(_) => panic!("IP 封禁状态码无效"),
};

pub(crate) fn denied_response() -> Response {
    let mut response = IP_BANNED.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn identify(
    Extension(bans): Extension<LoginIpBans>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(ConnectInfo(peer)) = request.extensions().get::<ConnectInfo<SocketAddr>>() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let client = forwarded_client_ip(peer.ip(), &request);
    let version = request.version();
    let mut response = if bans.locked_until(client).is_some() {
        denied_response()
    } else {
        request.extensions_mut().insert(ClientIp(client));
        next.run(request).await
    };
    // HTTP/2 与 HTTP/3 禁止 Connection 逐跳头。
    if response.status() == IP_BANNED && matches!(version, Version::HTTP_10 | Version::HTTP_11) {
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

fn forwarded_client_ip(peer: IpAddr, request: &Request) -> IpAddr {
    let peer = peer.to_canonical();
    request
        .headers()
        .get("x-real-ip")
        .and_then(parse_ip_header)
        .or_else(|| {
            request
                .headers()
                .get("x-forwarded-for")
                .and_then(parse_ip_header)
        })
        .unwrap_or(peer)
}

fn parse_ip_header(value: &HeaderValue) -> Option<IpAddr> {
    let value = value.to_str().ok()?.trim();
    let value = value.split(',').next()?.trim();
    if value.is_empty() {
        return None;
    }
    value
        .parse::<IpAddr>()
        .ok()
        .map(|address| address.to_canonical())
}

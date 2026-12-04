//! 从可信反代或直接连接识别管理请求来源，在路由处理前检查封禁。

use crate::LoginIpBans;
use axum::{
    Extension, Router,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, Version, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use std::net::{IpAddr, SocketAddr};
use tunnel_gateway::TrustedProxyPeers;

#[derive(Clone, Copy)]
pub struct ClientIp(pub IpAddr);

impl ClientIp {
    pub fn attach(router: Router, trusted: TrustedProxyPeers) -> Router {
        router.layer(middleware::from_fn_with_state(trusted, identify))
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
    State(trusted): State<TrustedProxyPeers>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(bans): Extension<LoginIpBans>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer = peer.ip().to_canonical();
    let client = if trusted.contains(peer) {
        forwarded_ip(request.headers()).unwrap_or(peer)
    } else {
        peer
    };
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

fn forwarded_ip(headers: &HeaderMap) -> Option<IpAddr> {
    let mut values = headers.get_all("x-real-ip").iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let ip: IpAddr = value.to_str().ok()?.parse().ok()?;
    let ip = ip.to_canonical();
    is_unicast(ip).then_some(ip)
}

fn is_unicast(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V4(address) if address.is_broadcast())
}

//! 从直连对端或管理反代套接字识别来源，在路由处理前检查封禁。

use crate::LoginIpBans;
use axum::{
    Extension, Router,
    extract::{ConnectInfo, Request},
    http::{HeaderMap, HeaderValue, StatusCode, Version, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use std::net::{IpAddr, SocketAddr};

/// 由服务端专用 Unix 监听入口为请求设置，直连入口不携带此标记。
#[derive(Clone, Copy)]
pub struct AdminProxySocket;

impl AdminProxySocket {
    /// 同一 HTTPS 识别规则用于管理会话和设备领证。
    pub fn uses_https(request: &Request) -> bool {
        if request.extensions().get::<Self>().is_none() {
            return false;
        }
        let mut protocols = request.headers().get_all("x-forwarded-proto").iter();
        protocols.next().is_some_and(|value| value == "https") && protocols.next().is_none()
    }
}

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
    let client = if request.extensions().get::<AdminProxySocket>().is_some() {
        let Some(ip) = forwarded_ip(request.headers()) else {
            return (
                StatusCode::BAD_REQUEST,
                "反向代理须提供一个有效的 X-Real-IP",
            )
                .into_response();
        };
        ip
    } else {
        let Some(ConnectInfo(peer)) = request.extensions().get::<ConnectInfo<SocketAddr>>() else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        peer.ip().to_canonical()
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

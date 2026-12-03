//! 解析管理接口的客户端 IP，并在路由处理前拒绝已封禁的来源。

use crate::{ApiError, LoginIpBans};
use anyhow::{Result, ensure};
use axum::{
    Extension, Router,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, Version, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use ipnet::{IpNet, Ipv4Net};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

const MAX_TRUSTED_NETWORKS: usize = 64;
const MAX_FORWARDED_HOPS: usize = 32;
const MAX_FORWARDED_BYTES: usize = 2048;

#[derive(Clone, Copy)]
pub struct ClientIp(pub IpAddr);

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

#[derive(Clone)]
pub struct TrustedAdminProxies(Arc<[IpNet]>);

impl TrustedAdminProxies {
    pub fn new(networks: Vec<String>) -> Result<Self> {
        ensure!(
            networks.len() <= MAX_TRUSTED_NETWORKS,
            "管理面最多信任 {MAX_TRUSTED_NETWORKS} 个代理地址或网段"
        );
        let networks = networks
            .iter()
            .map(|network| parse_network(network))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self(networks.into()))
    }

    pub fn attach(self, router: Router) -> Router {
        router.layer(middleware::from_fn_with_state(self, identify))
    }

    /// 校验由受信反向代理提供的单个 HTTPS 协议声明。
    pub fn is_trusted_https(&self, peer: IpAddr, headers: &HeaderMap) -> bool {
        let mut protocols = headers.get_all("x-forwarded-proto").iter();
        self.contains(peer.to_canonical())
            && protocols.next().is_some_and(|value| value == "https")
            && protocols.next().is_none()
    }

    fn contains(&self, address: IpAddr) -> bool {
        self.0.iter().any(|net| net.contains(&address))
    }

    fn forwarded_ip(&self, peer: IpAddr, headers: &HeaderMap) -> Result<IpAddr, ApiError> {
        if !self.contains(peer) {
            return Ok(peer);
        }
        let forwarded = headers.get_all("x-forwarded-for");
        let mut address = peer;
        let mut bytes = 0;
        let mut hops = 0;
        let invalid = || ApiError(StatusCode::BAD_REQUEST, "代理转发的客户端地址无效");
        // 从连接侧向客户端逐跳回溯，遇到首个不受信地址便停止。
        for value in forwarded.iter().rev() {
            bytes += value.as_bytes().len();
            if bytes > MAX_FORWARDED_BYTES {
                return Err(invalid());
            }
            for hop in value.to_str().map_err(|_| invalid())?.rsplit(',') {
                hops += 1;
                if hops > MAX_FORWARDED_HOPS {
                    return Err(invalid());
                }
                let next = hop
                    .trim()
                    .parse::<IpAddr>()
                    .map_err(|_| invalid())?
                    .to_canonical();
                if next.is_unspecified() || next.is_multicast() {
                    return Err(invalid());
                }
                if !self.contains(next) {
                    return Ok(next);
                }
                address = next;
            }
        }
        Ok(address)
    }
}

fn parse_network(value: &str) -> Result<IpNet> {
    let network = if value.contains('/') {
        value.parse::<IpNet>()?
    } else {
        IpNet::from(value.parse::<IpAddr>()?.to_canonical())
    };
    let network = match network {
        IpNet::V6(network) if network.prefix_len() >= 96 => {
            match network.network().to_ipv4_mapped() {
                Some(ip) => IpNet::V4(Ipv4Net::new(ip, network.prefix_len() - 96)?),
                None => IpNet::V6(network),
            }
        }
        network => network,
    }
    .trunc();
    ensure!(
        network.prefix_len() > 0
            && !network.network().is_unspecified()
            && !network.network().is_multicast(),
        "管理面可信代理需要具体的单播 IP 地址或网段"
    );
    Ok(network)
}

async fn identify(
    State(proxies): State<TrustedAdminProxies>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(bans): Extension<LoginIpBans>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer = peer.ip().to_canonical();
    let client = match proxies.forwarded_ip(peer, request.headers()) {
        Ok(client) => client,
        Err(error) => {
            // 转发链错误不得把失败计入代理地址。
            let mut response = error.into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return response;
        }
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

//! 设备经过 TLS 拨号并协商原生 WebSocket 入口

use super::{
    ClientConnector, Io, Socket, TransportToken, generation_header, limits, peer_generation,
    tune_tcp,
};
use crate::relay_transport::{RelayFeatures, read_relay_features, write_relay_features};
use anyhow::{Context, Result, bail, ensure};
use std::time::Duration;
use tokio::time::timeout;
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{
        Error,
        client::IntoClientRequest,
        http::{HeaderValue, StatusCode, Uri, header::AUTHORIZATION},
    },
};
use tunnel_protocol::{
    CONTROL, IO_TIMEOUT_SECS, PEER_GENERATION, PEER_GENERATION_HEADER, PEER_WINDOW_HEADER,
    SUBPROTOCOL, UDP_SESSION_HEADER, relay_protocol::RelayProtocols,
};

mod native;

/// 入口地址不接受用户信息和查询参数
pub async fn connect(endpoint: &str, path: &str, tls: &ClientConnector) -> Result<Socket> {
    connect_with_udp(endpoint, path, tls, false).await
}

/// 仅为支持多数据报的控制或访问连接声明能力。
pub async fn connect_with_udp(
    endpoint: &str,
    path: &str,
    tls: &ClientConnector,
    udp_session: bool,
) -> Result<Socket> {
    Ok(connect_with_capabilities(
        endpoint,
        path,
        tls,
        Capabilities {
            udp_session,
            ..Capabilities::default()
        },
    )
    .await?
    .0)
}

/// 能力随已认证控制连接协商，存量客户端仍可接入。
pub async fn connect_control(
    endpoint: &str,
    tls: &ClientConnector,
    p2p: bool,
    proxy_protocol: bool,
    relay_protocols: Option<RelayProtocols>,
    relay_compression: Option<bool>,
) -> Result<Socket> {
    Ok(connect_with_capabilities(
        endpoint,
        tunnel_protocol::CONTROL,
        tls,
        Capabilities {
            udp_session: true,
            p2p,
            proxy_protocol,
            relay_protocols,
            relay_compression,
            config_snapshot: true,
            ..Capabilities::default()
        },
    )
    .await?
    .0)
}

/// 旧网关未确认流量自报能力时，访问者只收发原有直连信令。
pub async fn connect_p2p_visit(
    endpoint: &str,
    path: &str,
    tls: &ClientConnector,
    attempt: Option<&str>,
) -> Result<(Socket, bool)> {
    let caps = Capabilities {
        p2p_traffic: true,
        p2p_path_selection: true,
        p2p_attempt: attempt,
        ..Capabilities::default()
    };
    connect_with_capabilities(endpoint, path, tls, caps).await
}

/// 中继请求保留失败的直连尝试编号。
pub async fn connect_p2p_fallback(
    endpoint: &str,
    path: &str,
    tls: &ClientConnector,
    attempt: &str,
) -> Result<Socket> {
    let caps = Capabilities {
        p2p_attempt: Some(attempt),
        ..Capabilities::default()
    };
    Ok(connect_with_capabilities(endpoint, path, tls, caps)
        .await?
        .0)
}

pub(super) async fn connect_relay(
    endpoint: &str,
    tls: &ClientConnector,
    relay_features: RelayFeatures,
) -> Result<Socket> {
    Ok(connect_with_capabilities(
        endpoint,
        tunnel_protocol::RELAY,
        tls,
        Capabilities {
            relay_features,
            ..Capabilities::default()
        },
    )
    .await?
    .0)
}

#[derive(Default)]
struct Capabilities<'a> {
    relay_features: RelayFeatures,
    udp_session: bool,
    proxy_protocol: bool,
    relay_protocols: Option<RelayProtocols>,
    relay_compression: Option<bool>,
    config_snapshot: bool,
    p2p: bool,
    p2p_traffic: bool,
    p2p_path_selection: bool,
    p2p_attempt: Option<&'a str>,
}

async fn connect_with_capabilities(
    endpoint: &str,
    path: &str,
    tls: &ClientConnector,
    caps: Capabilities<'_>,
) -> Result<(Socket, bool)> {
    if path == CONTROL && matches!(endpoint.split_once("://"), Some(("tls" | "tcp" | "ws", _))) {
        let address: Uri = endpoint.parse()?;
        let socket = native::connect(
            &address,
            tls,
            tunnel_protocol::control_auth::Capabilities {
                udp_session: caps.udp_session,
                proxy_protocol: caps.proxy_protocol,
                p2p: caps.p2p,
                p2p_candidates: true,
                rotation: true,
                config_snapshot: caps.config_snapshot,
                relay_protocols: caps.relay_protocols.map(|protocols| protocols.to_string()),
                relay_compression: caps.relay_compression,
            },
        )
        .await?;
        return Ok((socket, false));
    }
    let uri: Uri = format!("{endpoint}{path}").parse()?;
    ensure!(
        uri.scheme_str() == Some("wss")
            && uri.query().is_none()
            && uri.authority().is_some_and(|a| !a.as_str().contains('@')),
        "只支持合法的 wss 入口"
    );
    let host = uri.host().context("入口缺少主机")?.trim_matches(['[', ']']);
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
    let port = uri.port_u16().unwrap_or(443);
    timeout(Duration::from_secs(IO_TIMEOUT_SECS), async {
        let tcp = tls
            .dialer
            .connect_tcp(host, port)
            .await
            .context("拨号 WSS 入口")?;
        tune_tcp(&tcp);
        let secured = tls
            .tls
            .connect(name, tcp)
            .await
            .context("建立入口 TLS 会话")?;
        let stream: Box<dyn Io> = Box::new(secured);
        let access = if !matches!(path, tunnel_protocol::ENROLL | tunnel_protocol::RELAY) {
            super::oidc_token::load().await?
        } else {
            None
        };
        upgrade_with_capabilities(&uri, stream, &tls.token, caps, access).await
    })
    .await
    .context("入口连接超时")?
}

pub(super) async fn upgrade_client(
    uri: &Uri,
    stream: Box<dyn Io>,
    token: &TransportToken,
    relay_features: RelayFeatures,
) -> Result<Socket> {
    let caps = Capabilities {
        relay_features,
        ..Capabilities::default()
    };
    Ok(upgrade_with_capabilities(uri, stream, token, caps, None)
        .await?
        .0)
}

async fn upgrade_with_capabilities(
    uri: &Uri,
    stream: Box<dyn Io>,
    token: &TransportToken,
    caps: Capabilities<'_>,
    access: Option<HeaderValue>,
) -> Result<(Socket, bool)> {
    let mut request = uri.to_string().into_client_request()?;
    request.headers_mut().insert(AUTHORIZATION, token.header());
    if let Some(access) = access {
        request
            .headers_mut()
            .insert(tunnel_protocol::OIDC_ACCESS_HEADER, access);
    }
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    request
        .headers_mut()
        .insert(PEER_GENERATION_HEADER, generation_header());
    if caps.udp_session {
        request
            .headers_mut()
            .insert(UDP_SESSION_HEADER, HeaderValue::from_static("1"));
    }
    if caps.proxy_protocol {
        request.headers_mut().insert(
            tunnel_protocol::proxy_protocol::CAPABILITY_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if uri.path() == tunnel_protocol::CONTROL {
        request.headers_mut().insert(
            tunnel_protocol::ROTATION_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if uri.path() == CONTROL || caps.p2p_traffic {
        request.headers_mut().insert(
            tunnel_protocol::p2p::CANDIDATES_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if uri.path() == CONTROL && caps.config_snapshot {
        request.headers_mut().insert(
            tunnel_protocol::snapshot::CAPABILITY_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if let Some(protocols) = caps.relay_protocols {
        request.headers_mut().insert(
            tunnel_protocol::relay_protocol::RELAY_PROTOCOLS_HEADER,
            HeaderValue::from_str(&protocols.to_string())?,
        );
    }
    if let Some(compression) = caps.relay_compression {
        request.headers_mut().insert(
            tunnel_protocol::relay_protocol::COMPRESSION_POLICY_HEADER,
            HeaderValue::from_static(if compression { "1" } else { "0" }),
        );
    }
    if caps.p2p {
        request.headers_mut().insert(
            tunnel_protocol::p2p::CAPABILITY_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if caps.p2p_traffic {
        request.headers_mut().insert(
            tunnel_protocol::p2p::TRAFFIC_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if caps.p2p_path_selection {
        request.headers_mut().insert(
            tunnel_protocol::p2p::PATH_SELECTION_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if let Some(attempt) = caps.p2p_attempt {
        request.headers_mut().insert(
            tunnel_protocol::p2p::ATTEMPT_HEADER,
            HeaderValue::from_str(attempt)?,
        );
    }
    write_relay_features(request.headers_mut(), caps.relay_features);
    let (ws, response) = match client_async_with_config(request, stream, Some(limits())).await {
        Err(Error::Http(response)) if response.status() == StatusCode::CONFLICT => {
            if let Some(window) = response
                .headers()
                .get(PEER_WINDOW_HEADER)
                .and_then(|value| value.to_str().ok())
            {
                bail!("本客户端兼容代次 {PEER_GENERATION} 不在网关支持范围 {window}");
            }
            return Err(Error::Http(response).into());
        }
        result => result?,
    };
    ensure!(
        response
            .headers()
            .get("sec-websocket-protocol")
            .is_some_and(|v| v == SUBPROTOCOL),
        "网关未确认原生协议版本"
    );
    let generation = peer_generation(response.headers())?;
    if uri.path() == CONTROL && caps.udp_session {
        tracing::info!(peer_generation = generation, "已协商网关兼容代次");
    }
    let p2p_traffic = caps.p2p_traffic
        && response
            .headers()
            .get(tunnel_protocol::p2p::TRAFFIC_HEADER)
            .is_some_and(|value| value == "1");
    ensure!(
        read_relay_features(response.headers())? == caps.relay_features,
        "网关未确认请求的工作中继功能"
    );
    let socket = Socket::websocket(ws).with_relay_compression(caps.relay_features.compression);
    Ok((socket, p2p_traffic))
}

//! 在双向 TLS 后协商 WebSocket 子协议和设备能力

use super::Capabilities;
use crate::relay_transport::{read_relay_features, write_relay_features};
use crate::{Io, Socket, TransportToken, generation_header, limits, peer_generation};
use anyhow::{Result, bail, ensure};
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{
        Error,
        client::IntoClientRequest,
        http::{HeaderValue, StatusCode, Uri, header::AUTHORIZATION},
    },
};
use tunnel_protocol::{
    CONTROL, PEER_GENERATION, PEER_GENERATION_HEADER, PEER_WINDOW_HEADER, SUBPROTOCOL,
    UDP_SESSION_HEADER,
};

pub(super) async fn upgrade_with_capabilities(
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
        request.headers_mut().insert(
            tunnel_protocol::proxy_protocol::UDP_CAPABILITY_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if uri.path() == tunnel_protocol::CONTROL {
        request.headers_mut().insert(
            tunnel_protocol::ROTATION_HEADER,
            HeaderValue::from_static("1"),
        );
        request.headers_mut().insert(
            tunnel_protocol::device_logs::CAPABILITY_HEADER,
            HeaderValue::from_static("1"),
        );
        request.headers_mut().insert(
            tunnel_protocol::device_extensions::SESSION_HEADER,
            HeaderValue::from_static("1"),
        );
        request.headers_mut().insert(
            tunnel_protocol::managed_visitors::XTCP_RETRY_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if uri.path() == CONTROL || caps.p2p_traffic {
        request.headers_mut().insert(
            tunnel_protocol::p2p::lease::HEADER,
            HeaderValue::from_static("1"),
        );
        request.headers_mut().insert(
            tunnel_protocol::p2p::CANDIDATES_HEADER,
            HeaderValue::from_static("1"),
        );
        request.headers_mut().insert(
            tunnel_protocol::p2p::REUSE_HEADER,
            HeaderValue::from_static("1"),
        );
        request.headers_mut().insert(
            tunnel_protocol::p2p::MANAGED_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if uri.path() == CONTROL {
        request.headers_mut().insert(
            tunnel_protocol::p2p::PROVIDER_AUDIT_HEADER,
            HeaderValue::from_static("1"),
        );
        request.headers_mut().insert(
            tunnel_protocol::p2p::PROVIDER_REPLAY_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if uri.path() == CONTROL && caps.config_snapshot {
        request.headers_mut().insert(
            tunnel_protocol::snapshot::CAPABILITY_HEADER,
            HeaderValue::from_static("1"),
        );
        request.headers_mut().insert(
            tunnel_protocol::snapshot::WORK_REVISION_HEADER,
            HeaderValue::from_static("1"),
        );
        request.headers_mut().insert(
            tunnel_protocol::snapshot::MAPPING_ASSIGNMENT_HEADER,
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
        request.headers_mut().insert(
            tunnel_protocol::p2p::TRAFFIC_REPLAY_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if caps.p2p_path_selection {
        request.headers_mut().insert(
            tunnel_protocol::p2p::PATH_SELECTION_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if caps.p2p_prewarm {
        request.headers_mut().insert(
            tunnel_protocol::p2p::PREWARM_HEADER,
            HeaderValue::from_static("1"),
        );
    }
    if let Some(attempt) = caps.p2p_attempt {
        request.headers_mut().insert(
            tunnel_protocol::p2p::ATTEMPT_HEADER,
            HeaderValue::from_str(attempt)?,
        );
    }
    if let Some(reason) = caps.p2p_backoff {
        request.headers_mut().insert(
            tunnel_protocol::p2p::BACKOFF_HEADER,
            HeaderValue::from_static(reason.code()),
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
    ensure!(
        !caps.p2p_prewarm
            || response
                .headers()
                .get(tunnel_protocol::p2p::PREWARM_HEADER)
                .is_some_and(|value| value == "1"),
        "网关未确认 XTCP 预热能力"
    );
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

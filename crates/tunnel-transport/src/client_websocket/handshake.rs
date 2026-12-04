//! 在双向 TLS 后协商 WebSocket 子协议和设备能力

use super::Capabilities;
use crate::relay_transport::{read_relay_features, write_relay_features};
use crate::{Io, Socket, TransportToken, generation_header, limits, peer_generation};
use anyhow::{Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{
        Error,
        client::IntoClientRequest,
        http::{HeaderValue, StatusCode, Uri, header::AUTHORIZATION},
    },
};
use tunnel_protocol::{
    CONTROL, PEER_GENERATION, PEER_GENERATION_HEADER, PEER_WINDOW_HEADER, UDP_SESSION_HEADER,
    binary, control_auth, websocket_subprotocol,
};

pub(super) async fn upgrade_with_capabilities(
    uri: &Uri,
    stream: Box<dyn Io>,
    token: &TransportToken,
    caps: Capabilities<'_>,
    access: Option<HeaderValue>,
) -> Result<(Socket, bool)> {
    let subprotocol = websocket_subprotocol(uri.path());
    let mut request = uri.to_string().into_client_request()?;
    request.headers_mut().insert(AUTHORIZATION, token.header());
    if let Some(access) = access {
        request
            .headers_mut()
            .insert(tunnel_protocol::OIDC_ACCESS_HEADER, access);
    }
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(subprotocol),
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
        if let Some(profile) = &caps.profile {
            use tunnel_protocol::device_profile::{PROFILE_HEADER, PROFILE_MAX_BYTES};
            profile.validate()?;
            let content = binary::encode(profile)?;
            ensure!(
                content.len() <= PROFILE_MAX_BYTES,
                "设备公开信息超出长度限制"
            );
            request.headers_mut().insert(
                PROFILE_HEADER,
                HeaderValue::from_str(&URL_SAFE_NO_PAD.encode(content))?,
            );
        }
        if let Some(interval) = caps.control_heartbeat {
            request
                .headers_mut()
                .insert(control_auth::HEARTBEAT_HEADER, HeaderValue::from(interval));
        }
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
        request.headers_mut().insert(
            tunnel_protocol::managed_visitors::LISTENER_RESERVE_HEADER,
            HeaderValue::from_static("1"),
        );
        request.headers_mut().insert(
            control_auth::TARGET_HEADERS_HEADER,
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
        request.headers_mut().insert(
            tunnel_protocol::p2p::TRAFFIC_CHECKPOINT_HEADER,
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
            .is_some_and(|v| v == subprotocol),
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
    let heartbeat = if let Some(requested) = caps.control_heartbeat {
        let mut values = response
            .headers()
            .get_all(control_auth::HEARTBEAT_HEADER)
            .iter();
        values
            .next()
            .map(|value| {
                let interval = value.to_str()?.parse::<u16>()?;
                ensure!(
                    control_auth::valid_heartbeat_secs(interval)
                        && requested == interval
                        && values.next().is_none(),
                    "网关控制心跳间隔无效"
                );
                Ok::<_, anyhow::Error>(interval)
            })
            .transpose()?
    } else {
        None
    };
    let socket = Socket::websocket(ws)
        .with_protocol(crate::protocol_for_path(uri.path()))
        .with_relay_compression(caps.relay_features.compression)
        .with_p2p_traffic_checkpoint(
            p2p_traffic
                && response
                    .headers()
                    .get(tunnel_protocol::p2p::TRAFFIC_CHECKPOINT_HEADER)
                    .is_some_and(|value| value == "1"),
        )
        .with_control_heartbeat(heartbeat);
    Ok((socket, p2p_traffic))
}

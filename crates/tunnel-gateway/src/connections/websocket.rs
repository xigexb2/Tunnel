//! TLS 上的二进制 WebSocket 入口握手

use super::super::{Role, control::ControlCapabilities, protocol_version, work_mux};
use super::Negotiated;
use std::time::Duration;
use tokio::time::timeout;
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{ErrorResponse, Request as HttpRequest, Response as HttpResponse},
        http::{HeaderMap, HeaderValue, StatusCode},
    },
};
use tunnel_protocol::{
    CONTROL, RELAY, UDP_SESSION_HEADER, control_auth, proxy_protocol,
    relay_protocol::{COMPRESSION_POLICY_HEADER, RELAY_PROTOCOLS_HEADER, RelayProtocols},
    websocket_subprotocol,
};
use tunnel_transport::{self as wire, Io, Socket};
use uuid::Uuid;

mod profile;

pub(super) async fn negotiate(
    stream: Box<dyn Io>,
    role: &Role,
    token: &wire::TransportTokenGate,
    outer_path: Option<&str>,
    handshake_timeout: Duration,
) -> anyhow::Result<Negotiated> {
    let mut path = String::new();
    let mut capabilities = ControlCapabilities::default();
    let mut access_token = None;
    let mut work = work_mux::Upgrade::default();
    // 握手回调的错误响应类型由 Tungstenite 接口指定。
    #[expect(clippy::result_large_err)]
    let callback = |req: &HttpRequest, mut res: HttpResponse| {
        let request_path = req.uri().path();
        let subprotocol = websocket_subprotocol(request_path);
        let protocol = req
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|value| value.to_str().ok());
        let allowed_host = match role {
            Role::SharedWeb(host) => host.accepts(req.uri(), req.headers()),
            _ => true,
        };
        let valid = allowed_host
            && outer_path.is_none_or(|outer| outer == request_path)
            && req.uri().query().is_none()
            && protocol == Some(subprotocol)
            && role.allows(request_path)
            && token.authorizes(req.headers());
        if !valid {
            let mut error =
                tokio_tungstenite::tungstenite::http::Response::new(Some("入口认证失败".into()));
            *error.status_mut() = tokio_tungstenite::tungstenite::http::StatusCode::FORBIDDEN;
            return Err(error);
        }
        capabilities.peer_generation = protocol_version::respond(req.headers(), &mut res)?;
        if request_path == RELAY {
            work = work_mux::respond(req.headers(), &mut res, true)?;
        }
        let mut tokens = req
            .headers()
            .get_all(tunnel_protocol::OIDC_ACCESS_HEADER)
            .iter();
        access_token = tokens.next().filter(|_| tokens.next().is_none()).cloned();
        path = request_path.to_owned();
        capabilities.udp_session = req
            .headers()
            .get(UDP_SESSION_HEADER)
            .is_some_and(|value| value == "1");
        capabilities.proxy_protocol = request_path == CONTROL
            && req
                .headers()
                .get(proxy_protocol::CAPABILITY_HEADER)
                .is_some_and(|value| value == "1");
        capabilities.proxy_udp = request_path == CONTROL
            && req
                .headers()
                .get(proxy_protocol::UDP_CAPABILITY_HEADER)
                .is_some_and(|value| value == "1");
        capabilities.p2p = req
            .headers()
            .get(tunnel_protocol::p2p::CAPABILITY_HEADER)
            .is_some_and(|value| value == "1");
        capabilities.p2p_traffic = !matches!(request_path, CONTROL | RELAY)
            && req
                .headers()
                .get(tunnel_protocol::p2p::TRAFFIC_HEADER)
                .is_some_and(|value| value == "1");
        capabilities.p2p_path_selection = req
            .headers()
            .get(tunnel_protocol::p2p::PATH_SELECTION_HEADER)
            .is_some_and(|value| value == "1");
        capabilities.p2p_traffic_replay = capabilities.p2p_traffic
            && capabilities.p2p_path_selection
            && has_flag(req.headers(), tunnel_protocol::p2p::TRAFFIC_REPLAY_HEADER);
        capabilities.p2p_attempt = req
            .headers()
            .get(tunnel_protocol::p2p::ATTEMPT_HEADER)
            .and_then(|value| Uuid::try_parse_ascii(value.as_bytes()).ok());
        if !matches!(request_path, CONTROL | RELAY) && capabilities.p2p_attempt.is_none() {
            let mut reasons = req
                .headers()
                .get_all(tunnel_protocol::p2p::BACKOFF_HEADER)
                .iter();
            capabilities.p2p_backoff = reasons
                .next()
                .filter(|_| reasons.next().is_none())
                .and_then(|value| {
                    tunnel_protocol::p2p::BackoffReason::from_header(value.as_bytes())
                });
        }
        if capabilities.p2p_traffic {
            res.headers_mut().insert(
                tunnel_protocol::p2p::TRAFFIC_HEADER,
                tokio_tungstenite::tungstenite::http::HeaderValue::from_static("1"),
            );
        }
        if capabilities.p2p_traffic_replay
            && has_flag(
                req.headers(),
                tunnel_protocol::p2p::TRAFFIC_CHECKPOINT_HEADER,
            )
        {
            res.headers_mut().insert(
                tunnel_protocol::p2p::TRAFFIC_CHECKPOINT_HEADER,
                HeaderValue::from_static("1"),
            );
        }
        capabilities.p2p_candidates =
            has_flag(req.headers(), tunnel_protocol::p2p::CANDIDATES_HEADER);
        capabilities.p2p_managed = has_flag(req.headers(), tunnel_protocol::p2p::MANAGED_HEADER);
        capabilities.p2p_provider_audit = request_path == CONTROL
            && has_flag(req.headers(), tunnel_protocol::p2p::PROVIDER_AUDIT_HEADER);
        capabilities.p2p_provider_replay = capabilities.p2p_provider_audit
            && has_flag(req.headers(), tunnel_protocol::p2p::PROVIDER_REPLAY_HEADER);
        capabilities.p2p_reuse = has_flag(req.headers(), tunnel_protocol::p2p::REUSE_HEADER);
        capabilities.p2p_signed_lease = capabilities.p2p_managed
            && has_flag(req.headers(), tunnel_protocol::p2p::lease::HEADER);
        capabilities.p2p_link_bandwidth = request_path == CONTROL
            && capabilities.p2p_signed_lease
            && has_flag(req.headers(), tunnel_protocol::p2p::LINK_BANDWIDTH_HEADER);
        capabilities.p2p_prewarm = capabilities.p2p_reuse
            && capabilities.p2p_traffic_replay
            && has_flag(req.headers(), tunnel_protocol::p2p::PREWARM_HEADER);
        if capabilities.p2p_prewarm {
            res.headers_mut().insert(
                tunnel_protocol::p2p::PREWARM_HEADER,
                tokio_tungstenite::tungstenite::http::HeaderValue::from_static("1"),
            );
        }
        capabilities.config_snapshot = request_path == CONTROL
            && has_flag(req.headers(), tunnel_protocol::snapshot::CAPABILITY_HEADER);
        capabilities.ddns = request_path == CONTROL
            && has_flag(req.headers(), control_auth::DDNS_CAPABILITY_HEADER);
        capabilities.proxy_protocol_v1 = request_path == CONTROL
            && has_flag(req.headers(), control_auth::PROXY_V1_CAPABILITY_HEADER);
        capabilities.mapping_assignment = capabilities.config_snapshot
            && has_flag(
                req.headers(),
                tunnel_protocol::snapshot::MAPPING_ASSIGNMENT_HEADER,
            );
        capabilities.work_revision = request_path == CONTROL
            && has_flag(
                req.headers(),
                tunnel_protocol::snapshot::WORK_REVISION_HEADER,
            );
        if request_path == CONTROL {
            capabilities.heartbeat_secs = heartbeat_interval(req.headers(), &mut res)?;
            if has_flag(req.headers(), control_auth::RESOURCES_HEADER) {
                res.headers_mut().insert(
                    control_auth::RESOURCES_HEADER,
                    HeaderValue::from_static("1"),
                );
            }
            capabilities.xtcp_retry = has_flag(
                req.headers(),
                tunnel_protocol::managed_visitors::XTCP_RETRY_HEADER,
            );
            capabilities.visitor_listener = has_flag(
                req.headers(),
                tunnel_protocol::managed_visitors::LISTENER_RESERVE_HEADER,
            );
            capabilities.target_headers =
                has_flag(req.headers(), control_auth::TARGET_HEADERS_HEADER);
            capabilities.device_logs = has_flag(
                req.headers(),
                tunnel_protocol::device_logs::CAPABILITY_HEADER,
            );
            capabilities.profile = profile::negotiate(req.headers(), &mut res)?;
            capabilities.relay_protocols = relay_protocols(req)?;
            capabilities.relay_compression =
                relay_compression(req, capabilities.relay_protocols.is_some())?;
        }
        capabilities.rotation = req
            .headers()
            .get(tunnel_protocol::ROTATION_HEADER)
            .is_some_and(|value| value == "1");
        res.headers_mut().insert(
            "sec-websocket-protocol",
            HeaderValue::from_static(subprotocol),
        );
        Ok(res)
    };
    let stream = timeout(
        handshake_timeout,
        accept_hdr_async_with_config(stream, callback, Some(wire::limits())),
    )
    .await??;
    Ok(Negotiated {
        socket: Socket::websocket(stream)
            .with_protocol(wire::protocol_for_path(&path))
            .with_relay_compression(work.features.compression),
        path,
        capabilities,
        access_token,
        work,
    })
}

fn has_flag(headers: &HeaderMap, header: &'static str) -> bool {
    let mut values = headers.get_all(header).iter();
    values.next().is_some_and(|value| value == "1") && values.next().is_none()
}

#[expect(clippy::result_large_err)]
fn heartbeat_interval(
    headers: &HeaderMap,
    response: &mut HttpResponse,
) -> Result<Option<u16>, ErrorResponse> {
    let mut values = headers.get_all(control_auth::HEARTBEAT_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let parsed = value
        .to_str()
        .ok()
        .and_then(|value| value.parse::<u16>().ok());
    if let Some(seconds) = parsed.filter(|value| control_auth::valid_heartbeat_secs(*value))
        && values.next().is_none()
    {
        response
            .headers_mut()
            .insert(control_auth::HEARTBEAT_HEADER, HeaderValue::from(seconds));
        return Ok(Some(seconds));
    }
    let mut error = ErrorResponse::new(Some("设备控制心跳间隔无效".into()));
    *error.status_mut() = StatusCode::BAD_REQUEST;
    Err(error)
}

#[expect(clippy::result_large_err)]
fn relay_protocols(req: &HttpRequest) -> Result<Option<RelayProtocols>, ErrorResponse> {
    let mut declarations = req.headers().get_all(RELAY_PROTOCOLS_HEADER).iter();
    let Some(value) = declarations.next() else {
        return Ok(None);
    };
    let parsed = value.to_str().ok().and_then(|value| value.parse().ok());
    if let Some(protocols) = parsed
        && declarations.next().is_none()
    {
        return Ok(Some(protocols));
    }
    Err(relay_declaration_error())
}

#[expect(clippy::result_large_err)]
fn relay_compression(
    req: &HttpRequest,
    has_protocols: bool,
) -> Result<Option<bool>, ErrorResponse> {
    let mut values = req.headers().get_all(COMPRESSION_POLICY_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if !has_protocols || values.next().is_some() {
        return Err(relay_declaration_error());
    }
    match value.as_bytes() {
        b"0" => Ok(Some(false)),
        b"1" => Ok(Some(true)),
        _ => Err(relay_declaration_error()),
    }
}

fn relay_declaration_error() -> ErrorResponse {
    let mut error = ErrorResponse::new(Some("工作中继能力声明无效".into()));
    *error.status_mut() = StatusCode::BAD_REQUEST;
    error
}

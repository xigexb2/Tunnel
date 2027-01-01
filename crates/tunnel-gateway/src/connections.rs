//! 原生入口的身份认证与请求分发

use super::control::ControlCapabilities;
use super::{P2pIngress, Role, ServerHooks, Tls, WorkTransport, device_stream, work_mux};
use anyhow::{Result, bail, ensure};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tunnel_pki as pki;
use tunnel_protocol::RELAY;
use tunnel_session::{DeviceUse, State};
use tunnel_transport::{self as wire, Io, Socket};

mod admission;
mod datagram_relay;
mod dispatch;
mod http1;
pub(crate) mod mqtt;
mod native_control;
mod quic_visitor;
mod secured;
mod shared_web;
mod visitor;
mod web_host;
mod websocket;

pub(super) use admission::ConnectionLimits;
pub use datagram_relay::RelayListeners;
pub use quic_visitor::QuicVisitor;
pub use web_host::WebHost;

use dispatch::serve_negotiated;

pub(super) const VISITOR_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

struct Negotiated {
    socket: Socket,
    path: String,
    capabilities: ControlCapabilities,
    access_token: Option<HeaderValue>,
    work: work_mux::Upgrade,
}

struct AcceptedDevice {
    fingerprint: String,
    device_use: DeviceUse,
    server_expires: i64,
    source: SocketAddr,
    local_port: u16,
}

pub(super) async fn accept(
    tcp: TcpStream,
    state: Arc<State>,
    config: Tls,
    role: Role,
    p2p: &P2pIngress,
    (token, hooks): (&wire::TransportTokenGate, &ServerHooks),
    permit: admission::ConnectionPermit,
) -> Result<()> {
    let source = tcp.peer_addr()?;
    let local_port = tcp.local_addr()?.port();
    let server_expires = config.expires_at;
    ensure!(server_expires > pki::now(), "服务端证书已过期");
    let (handshake_timeout, tcp_keepalive_secs) = if matches!(&role, Role::Relay) {
        (
            state.relay_handshake_timeout,
            state.relay_tcp_keepalive_secs,
        )
    } else {
        (VISITOR_HANDSHAKE_TIMEOUT, 0)
    };
    let secured = secured::accept(tcp, &config, &role, handshake_timeout, tcp_keepalive_secs)
        .await
        .inspect_err(|_| tunnel_session::metrics::communication::handshake_failed())?;
    tunnel_session::metrics::communication::secure();
    let secured::Secured {
        stream,
        fingerprint,
        native,
        relay,
        visitor,
        http2,
        http1,
        compression_policy,
        work_revision,
        p2p_managed,
        device_logs,
        mapping_assignment,
        xtcp_retry,
        p2p_link_bandwidth,
        control_extensions,
        control_liveness,
        ddns,
        proxy_protocol_v1,
        outer_path,
    } = secured;
    let device_use = device_stream::certificate_use(&state, &fingerprint, false).await?;
    let stream: Box<dyn Io> =
        Box::new(device_stream::DeviceStream::new(stream, device_use.clone()));
    if relay {
        let _permit = permit.admit(RELAY)?;
        let transport = if outer_path.is_some() {
            WorkTransport::WsTls
        } else {
            WorkTransport::TcpTls
        };
        return super::stream_relay::serve_shared(
            state,
            stream,
            fingerprint,
            device_use,
            server_expires,
            token,
            (hooks, source, transport),
        )
        .await;
    }
    if http2 {
        let _permit = permit.admit("/")?;
        let web_host = match &role {
            Role::Visit => None,
            Role::SharedWeb(host) => Some(host),
            _ => bail!("HTTP 双流只能连接业务入口"),
        };
        return super::http_stream::serve(
            stream,
            state,
            super::http_stream::SessionOrigin {
                fingerprint,
                device_use,
                source,
                local_port,
                server_expires,
                token,
                hooks,
                web_host,
                outer_path: outer_path.as_deref(),
            },
        )
        .await;
    }
    let Negotiated {
        socket,
        path,
        mut capabilities,
        access_token,
        work,
    } = if visitor {
        visitor::negotiate(stream, token, handshake_timeout).await?
    } else if native {
        native_control::negotiate(stream, Some(token), compression_policy, control_liveness).await?
    } else if http1 {
        http1::negotiate(stream, &role, token, outer_path.as_deref()).await?
    } else {
        websocket::negotiate(
            stream,
            &role,
            token,
            outer_path.as_deref(),
            handshake_timeout,
        )
        .await?
    };
    let _permit = permit.admit(&path)?;
    if native {
        capabilities.work_revision = work_revision;
        capabilities.p2p_managed = p2p_managed;
        // 原生直连协议同时支持独立流量上报、会话复用和签名租约。
        capabilities.p2p_provider_audit = p2p_managed;
        capabilities.p2p_provider_replay = p2p_managed;
        capabilities.p2p_reuse = p2p_managed;
        capabilities.p2p_signed_lease = p2p_managed;
        capabilities.p2p_link_bandwidth = p2p_link_bandwidth;
        capabilities.device_logs = device_logs;
        capabilities.mapping_assignment = mapping_assignment && capabilities.config_snapshot;
        capabilities.xtcp_retry = xtcp_retry;
        capabilities.visitor_listener = control_extensions;
        capabilities.target_headers = control_extensions;
    }
    // DDNS 扩展只在 TLS 或 WebSocket 握手明确声明能力时启用。
    capabilities.ddns = capabilities.ddns || ddns;
    capabilities.proxy_protocol_v1 = capabilities.proxy_protocol_v1 || proxy_protocol_v1;
    capabilities.endpoint = capabilities
        .profile
        .as_ref()
        .is_some_and(tunnel_protocol::device_profile::DeviceProfile::is_endpoint);
    if capabilities.endpoint {
        // Endpoint 只接收访问端配置，禁止协商提供端映射快照和工作修订能力。
        capabilities.mapping_assignment = false;
        capabilities.config_snapshot = false;
        capabilities.work_revision = false;
    }
    // 握手任务仅保留分发句柄，避免把各协议的异步状态嵌进同一任务。
    Box::pin(serve_negotiated(
        state,
        Negotiated {
            socket,
            path,
            capabilities,
            access_token,
            work,
        },
        AcceptedDevice {
            fingerprint,
            device_use,
            server_expires,
            source,
            local_port,
        },
        p2p,
        (token, hooks),
    ))
    .await
}

pub(super) async fn accept_quic_visitor(
    stream: Box<dyn Io>,
    state: Arc<State>,
    fingerprint: String,
    server_expires: i64,
    (source, local_port): (SocketAddr, u16),
    p2p: &P2pIngress,
    (token, hooks): (&wire::TransportTokenGate, &ServerHooks),
) -> Result<()> {
    let device_use = device_stream::certificate_use(&state, &fingerprint, false).await?;
    let secured = Box::new(device_stream::DeviceStream::new(stream, device_use.clone()));
    let negotiated = visitor::negotiate(secured, token, VISITOR_HANDSHAKE_TIMEOUT).await?;
    Box::pin(serve_negotiated(
        state,
        negotiated,
        AcceptedDevice {
            fingerprint,
            device_use,
            server_expires,
            source,
            local_port,
        },
        p2p,
        (token, hooks),
    ))
    .await
}

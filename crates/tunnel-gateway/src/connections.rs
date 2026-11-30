//! 原生入口的身份认证与请求分发

use super::control::{ControlCapabilities, control};
use super::private_access::VisitRequest;
use super::visitors::{VisitOptions, visit};
use super::{
    P2pIngress, Role, ServerHooks, Tls, WorkOrigin, WorkTransport, bind, device_stream, p2p,
    work_mux::{self, AuthorizedWork, WorkSession},
};
use anyhow::{Context, Result, bail, ensure};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tunnel_pki as pki;
use tunnel_protocol::{CONTROL, ENROLL, RELAY, Request, Response};
use tunnel_session::State;
use tunnel_storage as store;
use tunnel_transport::{self as wire, Io, Socket};

mod admission;
mod http1;
mod native_control;
mod secured;
mod shared_web;
mod web_host;
mod websocket;

pub(super) use admission::ConnectionLimits;
pub use web_host::WebHost;
struct Negotiated {
    socket: Socket,
    path: String,
    capabilities: ControlCapabilities,
    access_token: Option<HeaderValue>,
    work: work_mux::Upgrade,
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
        (Duration::from_secs(5), 0)
    };
    let secured::Secured {
        stream,
        fingerprint,
        native,
        relay,
        http2,
        http1,
        compression_policy,
        work_revision,
        p2p_managed,
        device_logs,
        mapping_assignment,
        xtcp_retry,
        outer_path,
    } = secured::accept(tcp, &config, &role, handshake_timeout, tcp_keepalive_secs).await?;
    let device_use = match &fingerprint {
        Some(fingerprint) => Some(device_stream::certificate_use(&state, fingerprint).await?),
        None => None,
    };
    let stream: Box<dyn Io> = match &device_use {
        Some(device) => Box::new(device_stream::DeviceStream::new(stream, device.clone())),
        None => stream,
    };
    if relay {
        let _permit = permit.admit(RELAY)?;
        return super::stream_relay::serve_shared(
            state,
            stream,
            fingerprint.context("缺少中继设备证书")?,
            device_use.context("缺少设备吊销信号")?,
            server_expires,
            token,
            (hooks, source),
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
                fingerprint: fingerprint.context("缺少客户端证书")?,
                device_use: device_use.context("缺少设备吊销信号")?,
                source: source.ip(),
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
        mut socket,
        path,
        mut capabilities,
        access_token,
        work,
    } = if native {
        native_control::negotiate(stream, token, compression_policy).await?
    } else if http1 {
        http1::negotiate(stream, &role, token, outer_path.as_deref()).await?
    } else {
        websocket::negotiate(
            stream,
            &role,
            fingerprint.is_some(),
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
        capabilities.device_logs = device_logs;
        capabilities.mapping_assignment = mapping_assignment && capabilities.config_snapshot;
        capabilities.xtcp_retry = xtcp_retry;
        // 本代原生控制 ALPN 同时支持设备扩展会话回执。
        capabilities.runtime_session = device_logs;
    }
    if work.features.multiplex {
        let fingerprint = fingerprint.context("缺少中继客户端证书")?;
        let device_use = device_use.context("缺少设备吊销信号")?;
        let (device, expires) = store::authorize(&state.db, &fingerprint).await?;
        return work_mux::serve(
            state,
            socket,
            token,
            WorkSession {
                identity: AuthorizedWork {
                    device,
                    fingerprint,
                    device_use,
                    expires: expires.min(server_expires),
                },
                authorization: work.authorization,
                compression: work.features.compression,
                hooks: hooks.clone(),
                source,
                transport: WorkTransport::Wss,
            },
        )
        .await;
    }
    let request: Request = {
        let _waiting = (path == RELAY).then(|| {
            state
                .work_metrics
                .relay
                .waiting(WorkTransport::Wss.protocol())
        });
        wire::receive(&mut socket).await?
    };
    if path == ENROLL {
        let Request::Enroll { token, csr } = request else {
            bail!("注册路径只能提交注册请求");
        };
        let result = store::enroll_device(&state.db, &state.issuer, token, csr).await;
        return finish_issue(socket, result).await;
    }
    let fingerprint = fingerprint.context("缺少客户端证书")?;
    let device_use = device_use.context("缺少设备吊销信号")?;
    let (device, expires) =
        if path == CONTROL && matches!(request, Request::Control | Request::ControlManaged) {
            store::authorize_control(&state.db, &fingerprint).await?
        } else {
            store::authorize(&state.db, &fingerprint).await?
        };
    let oidc_expiry = if path != RELAY {
        match hooks.oidc_expires(
            access_token.as_ref().and_then(|token| token.to_str().ok()),
            &device.id,
        ) {
            Ok(expiry) => expiry,
            Err(_) => {
                tracing::debug!(device_id = %device.id, "设备 OIDC 验证失败");
                return wire::send(
                    &mut socket,
                    &Response::Error {
                        message: "设备 OIDC 验证失败".into(),
                    },
                )
                .await;
            }
        }
    } else {
        None
    };
    let expires = expires
        .min(server_expires)
        .min(oidc_expiry.unwrap_or(i64::MAX));
    match request {
        Request::P2pTrafficReplay {
            access_id,
            sampled_at_ms,
            bytes_up,
            bytes_down,
        } if path == CONTROL => {
            p2p::replay::submit(
                (&state, socket, device, expires),
                (access_id, sampled_at_ms, bytes_up, bytes_down),
            )
            .await
        }
        Request::PublishMapping { .. } if path == CONTROL => {
            wire::send(
                &mut socket,
                &Response::MappingPublishRejected {
                    reason: tunnel_protocol::mapping_source::Rejection::Forbidden,
                },
            )
            .await
        }
        Request::Renew { csr } if path == CONTROL => {
            let result = state
                .db
                .issue_device_rotation(&state.issuer, &device.id, &fingerprint, None, csr)
                .await;
            finish_issue(socket, result).await
        }
        Request::RenewIdentity { operation_id, csr } if path == CONTROL => {
            let result = state
                .db
                .issue_device_rotation(
                    &state.issuer,
                    &device.id,
                    &fingerprint,
                    Some(operation_id),
                    csr,
                )
                .await;
            finish_issue(socket, result).await
        }
        request @ (Request::Control | Request::ControlManaged) if path == CONTROL => {
            capabilities.managed = matches!(request, Request::ControlManaged);
            control(
                state,
                socket,
                device,
                fingerprint,
                expires,
                (capabilities, device_use),
                (source, hooks),
            )
            .await
        }
        Request::P2pProvider { access_id, trust } if path == CONTROL => {
            let peer = p2p::Peer {
                socket,
                device,
                certificate: fingerprint,
                expires,
                source: source.ip(),
                local_port,
                candidates: capabilities.p2p_candidates,
                managed: capabilities.p2p_managed,
            };
            p2p.provider(&state, access_id, trust, peer).await
        }
        Request::P2pVisitManaged { grant, trust } if !matches!(path.as_str(), CONTROL | RELAY) => {
            let peer = p2p::Peer {
                socket,
                device,
                certificate: fingerprint,
                expires,
                source: source.ip(),
                local_port,
                candidates: capabilities.p2p_candidates,
                managed: capabilities.p2p_managed,
            };
            p2p.visitor(
                (&state, hooks),
                peer,
                &path,
                grant,
                trust,
                p2p::VisitCapabilities {
                    report_traffic: capabilities.p2p_traffic,
                    replay_traffic: capabilities.p2p_traffic_replay,
                    select_path: capabilities.p2p_path_selection,
                    attempt: capabilities.p2p_attempt,
                },
            )
            .await
        }
        request @ (Request::Bind { .. } | Request::BindVersioned { .. }) if path == RELAY => {
            bind(
                state,
                socket,
                device,
                &fingerprint,
                tunnel_protocol::snapshot::WorkBinding::from_request(request)
                    .context("工作票据格式无效")?,
                (expires, device_use),
                WorkOrigin {
                    hooks,
                    source,
                    transport: WorkTransport::Wss,
                },
            )
            .await
        }
        Request::VisitManaged { grant, kind } if !matches!(path.as_str(), CONTROL | RELAY) => {
            let options = VisitOptions {
                request: VisitRequest { kind, grant },
                hooks,
                expires,
                certificate: &fingerprint,
                device_use,
                udp_session: capabilities.udp_session,
                source: source.ip(),
                local_port,
                fallback: capabilities
                    .p2p_attempt
                    .filter(|_| kind == tunnel_protocol::managed_visitors::Kind::Xtcp)
                    .map(|attempt| (p2p, attempt, fingerprint.as_str())),
                p2p_backoff: capabilities
                    .p2p_backoff
                    .filter(|_| kind == tunnel_protocol::managed_visitors::Kind::Xtcp),
                expected: None,
            };
            visit(state, socket, device, &path, options).await
        }
        Request::Visit { .. } | Request::VisitPrivate { .. } | Request::P2pVisit { .. } => {
            wire::send(
                &mut socket,
                &Response::Error {
                    message: "访问者需要服务端分配的托管租约".into(),
                },
            )
            .await
        }
        _ => bail!("请求与路由角色不匹配"),
    }
}

async fn finish_issue(mut socket: Socket, result: Result<store::Issued>) -> Result<()> {
    let response = match result {
        Ok(cert) => Response::Certificate {
            chain: cert.chain,
            expires_at: cert.expires,
        },
        Err(error) => {
            tracing::debug!(%error, "证书请求失败");
            Response::Error {
                message: "证书申请被拒绝".into(),
            }
        }
    };
    wire::send(&mut socket, &response).await
}

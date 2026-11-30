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
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tunnel_pki as pki;
use tunnel_protocol::{CONTROL, ENROLL, PrivateKind, RELAY, Request, Response, control_auth};
use tunnel_session::State;
use tunnel_storage as store;
use tunnel_transport::{self as wire, Io, Socket};

mod local_mapping;
mod native_control;
mod websocket;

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
    token: &wire::TransportTokenGate,
    hooks: &ServerHooks,
) -> Result<()> {
    let source = tcp.peer_addr()?;
    let local_port = tcp.local_addr()?.port();
    let server_expires = config.expires_at;
    ensure!(server_expires > pki::now(), "服务端证书已过期");
    // 报名使用独立 CA，证书不作为正式设备身份查询。
    let config = match role {
        Role::Enroll => config.enrollment.context("注册入口未启用")?,
        Role::Visit => {
            let mut business = config.authenticated.as_ref().clone();
            business.alpn_protocols = vec![wire::http_stream::ALPN.to_vec()];
            Arc::new(business)
        }
        Role::Control => config.control,
        Role::Relay => config.authenticated,
    };
    wire::tune_tcp(&tcp);
    let (tls, outer_ws) = timeout(Duration::from_secs(5), async {
        let (carrier, outer_ws) = if matches!(role, Role::Control) {
            native_control::accept_carrier(tcp).await?
        } else {
            (Box::new(tcp) as Box<dyn Io>, false)
        };
        let tls = TlsAcceptor::from(config).accept(carrier).await?;
        Ok::<_, anyhow::Error>((tls, outer_ws))
    })
    .await??;
    let alpn = tls.get_ref().1.alpn_protocol();
    let compression_policy = alpn == Some(control_auth::POLICY_TLS_ALPN);
    let native = compression_policy || alpn == Some(control_auth::TLS_ALPN);
    ensure!(!outer_ws || native, "WS 内层 TLS 未协商设备控制协议");
    let http2 = alpn == Some(wire::http_stream::ALPN);
    let certificate = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .context("缺少客户端证书")?;
    let fingerprint =
        (!matches!(role, Role::Enroll)).then(|| pki::fingerprint(certificate.as_ref()));
    let device_use = match &fingerprint {
        Some(fingerprint) => Some(device_stream::certificate_use(&state, fingerprint).await?),
        None => None,
    };
    let stream: Box<dyn Io> = match &device_use {
        Some(device) => Box::new(device_stream::DeviceStream::new(
            Box::new(tls),
            device.clone(),
        )),
        None => Box::new(tls),
    };
    if http2 {
        ensure!(matches!(role, Role::Visit), "HTTP 双流只能连接业务入口");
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
            },
        )
        .await;
    }
    let Negotiated {
        mut socket,
        path,
        capabilities,
        access_token,
        work,
    } = if native {
        native_control::negotiate(stream, token, compression_policy).await?
    } else {
        websocket::negotiate(stream, role, fingerprint.is_some(), token).await?
    };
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
    let request: Request = wire::receive(&mut socket).await?;
    if path == ENROLL {
        let Request::Enroll { token, csr } = request else {
            bail!("注册路径只能提交注册请求");
        };
        let result = store::enroll_device(&state.db, &state.issuer, token, csr).await;
        return finish_issue(socket, result).await;
    }
    let fingerprint = fingerprint.context("缺少客户端证书")?;
    let device_use = device_use.context("缺少设备吊销信号")?;
    let (device, expires) = if path == CONTROL && matches!(request, Request::Control) {
        store::authorize_control(&state.db, &fingerprint).await?
    } else {
        store::authorize(&state.db, &fingerprint).await?
    };
    let oidc_expiry = if matches!(role, Role::Control | Role::Visit) {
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
        Request::PublishMapping { publication } if path == CONTROL => {
            local_mapping::publish(
                &state,
                socket,
                local_mapping::Publisher {
                    device: &device,
                    fingerprint: &fingerprint,
                    device_use: &device_use,
                    expires,
                },
                hooks,
                publication,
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
        Request::Control if path == CONTROL => {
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
            };
            p2p.provider(&state, access_id, trust, peer).await
        }
        Request::P2pVisit { secret, trust } if !matches!(path.as_str(), CONTROL | RELAY) => {
            let peer = p2p::Peer {
                socket,
                device,
                certificate: fingerprint,
                expires,
                source: source.ip(),
                local_port,
                candidates: capabilities.p2p_candidates,
            };
            p2p.visitor(
                (&state, hooks),
                peer,
                &path,
                secret,
                trust,
                p2p::VisitCapabilities {
                    report_traffic: capabilities.p2p_traffic,
                    select_path: capabilities.p2p_path_selection,
                    attempt: capabilities.p2p_attempt,
                },
            )
            .await
        }
        Request::Bind { ticket } if path == RELAY => {
            bind(
                state,
                socket,
                device,
                &fingerprint,
                ticket,
                (expires, device_use),
                WorkOrigin {
                    hooks,
                    source,
                    transport: WorkTransport::Wss,
                },
            )
            .await
        }
        Request::Visit { kind } if !matches!(path.as_str(), CONTROL | RELAY) => {
            let options = VisitOptions {
                request: VisitRequest::Public(kind),
                hooks,
                expires,
                device_use,
                udp_session: capabilities.udp_session,
                source: source.ip(),
                local_port,
                fallback: None,
                expected: None,
            };
            visit(state, socket, device, &path, options).await
        }
        Request::VisitPrivate { kind, secret } if !matches!(path.as_str(), CONTROL | RELAY) => {
            let options = VisitOptions {
                request: VisitRequest::Private { kind, secret },
                hooks,
                expires,
                device_use,
                udp_session: capabilities.udp_session,
                source: source.ip(),
                local_port,
                fallback: capabilities
                    .p2p_attempt
                    .filter(|_| kind == PrivateKind::Xtcp)
                    .map(|attempt| (p2p, attempt, fingerprint.as_str())),
                expected: None,
            };
            visit(state, socket, device, &path, options).await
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

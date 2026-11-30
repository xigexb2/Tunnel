//! 原生 WSS 入口的身份认证与请求分发

use super::control::{ControlCapabilities, control};
use super::private_access::VisitRequest;
use super::visitors::{VisitOptions, visit};
use super::{
    P2pIngress, Role, ServerHooks, Tls, WorkOrigin, WorkTransport, bind, device_stream, p2p,
    protocol_version,
};
use anyhow::{Context, Result, bail, ensure};
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::handshake::server::{Request as HttpRequest, Response as HttpResponse},
};
use tunnel_pki as pki;
use tunnel_protocol::{
    CONTROL, ENROLL, PrivateKind, RELAY, Request, Response, SUBPROTOCOL, UDP_SESSION_HEADER,
    proxy_protocol,
};
use tunnel_session::State;
use tunnel_storage as store;
use tunnel_transport::{self as wire, Io, Socket};
use uuid::Uuid;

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
        Role::Control | Role::Relay => config.authenticated,
    };
    wire::tune_tcp(&tcp);
    let tls = timeout(
        Duration::from_secs(5),
        TlsAcceptor::from(config).accept(tcp),
    )
    .await??;
    let http2 = tls.get_ref().1.alpn_protocol() == Some(wire::http_stream::ALPN);
    let certificate = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .context("缺少客户端证书")?;
    let fingerprint =
        (!matches!(role, Role::Enroll)).then(|| pki::fingerprint(certificate.as_ref()));
    let mut path = String::new();
    let mut capabilities = ControlCapabilities::default();
    let mut access_token = None;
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
    // 握手回调的错误响应类型由 Tungstenite 接口指定。
    #[expect(clippy::result_large_err)]
    let callback = |req: &HttpRequest, mut res: HttpResponse| {
        let request_path = req.uri().path();
        let protocol = req
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|value| value.to_str().ok());
        let valid = req.uri().query().is_none()
            && protocol == Some(SUBPROTOCOL)
            && role.allows(request_path)
            && token.authorizes(req.headers())
            && (request_path == ENROLL || fingerprint.is_some());
        if !valid {
            let mut error =
                tokio_tungstenite::tungstenite::http::Response::new(Some("入口认证失败".into()));
            *error.status_mut() = tokio_tungstenite::tungstenite::http::StatusCode::FORBIDDEN;
            return Err(error);
        }
        capabilities.peer_generation = protocol_version::respond(req.headers(), &mut res)?;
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
        capabilities.p2p = req
            .headers()
            .get(tunnel_protocol::p2p::CAPABILITY_HEADER)
            .is_some_and(|value| value == "1");
        capabilities.p2p_traffic = !matches!(request_path, CONTROL | ENROLL | RELAY)
            && req
                .headers()
                .get(tunnel_protocol::p2p::TRAFFIC_HEADER)
                .is_some_and(|value| value == "1");
        capabilities.p2p_path_selection = req
            .headers()
            .get(tunnel_protocol::p2p::PATH_SELECTION_HEADER)
            .is_some_and(|value| value == "1");
        capabilities.p2p_attempt = req
            .headers()
            .get(tunnel_protocol::p2p::ATTEMPT_HEADER)
            .and_then(|value| Uuid::try_parse_ascii(value.as_bytes()).ok());
        if capabilities.p2p_traffic {
            res.headers_mut().insert(
                tunnel_protocol::p2p::TRAFFIC_HEADER,
                tokio_tungstenite::tungstenite::http::HeaderValue::from_static("1"),
            );
        }
        capabilities.rotation = req
            .headers()
            .get(tunnel_protocol::ROTATION_HEADER)
            .is_some_and(|value| value == "1");
        res.headers_mut().insert(
            "sec-websocket-protocol",
            SUBPROTOCOL.parse().map_err(|_| {
                tokio_tungstenite::tungstenite::http::Response::new(Some("协议配置无效".into()))
            })?,
        );
        Ok(res)
    };
    let stream = timeout(
        Duration::from_secs(5),
        accept_hdr_async_with_config(stream, callback, Some(wire::limits())),
    )
    .await??;
    let mut socket = Socket::websocket(stream);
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
            };
            p2p.visitor(
                &state,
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

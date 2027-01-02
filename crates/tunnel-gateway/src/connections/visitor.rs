//! 原生访问者握手和托管业务请求分发。

use super::{ControlCapabilities, Negotiated};
use crate::{P2pIngress, ServerHooks, p2p};
use crate::{
    private_access::VisitRequest,
    visitors::{VisitOptions, visit},
};
use anyhow::{Context, Result, bail, ensure};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::http::{HeaderMap, HeaderValue, header::AUTHORIZATION};
use tunnel_protocol::{
    PEER_GENERATION, Request, binary::envelope::Protocol, managed_visitors::Kind,
    p2p::BackoffReason, visitor_auth,
};
use tunnel_session::{DeviceUse, State};
use tunnel_storage::Client;
use tunnel_transport::{self as wire, Io, Socket};

pub(super) async fn negotiate(
    stream: Box<dyn Io>,
    token: &wire::TransportTokenGate,
    budget: Duration,
) -> Result<Negotiated> {
    timeout(budget, async {
        let mut socket = Socket::native(stream).with_protocol(Protocol::Visitor);
        let hello: visitor_auth::Hello = wire::receive(&mut socket).await?;
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, sensitive_header(&hello.authorization)?);
        ensure!(token.authorizes(&headers), "访问者入口认证失败");
        let peer_generation = wire::check_generation(hello.generation)?;
        tunnel_protocol::validate_path(&hello.path)?;
        let access_token = hello
            .oidc_access
            .as_deref()
            .map(sensitive_header)
            .transpose()?;
        let p2p_backoff = hello
            .p2p_backoff
            .as_deref()
            .map(|reason| {
                BackoffReason::from_header(reason.as_bytes()).context("XTCP 退避原因无效")
            })
            .transpose()?;
        ensure!(
            (!hello.p2p_prewarm || hello.p2p_traffic)
                && (hello.p2p_attempt.is_none() || p2p_backoff.is_none()),
            "访问者 XTCP 能力声明无效"
        );
        let capabilities = ControlCapabilities {
            peer_generation,
            udp_session: hello.udp_session,
            p2p_candidates: hello.p2p_traffic,
            p2p_managed: hello.p2p_traffic,
            p2p_reuse: hello.p2p_traffic,
            p2p_signed_lease: hello.p2p_traffic,
            p2p_traffic: hello.p2p_traffic,
            p2p_traffic_replay: hello.p2p_traffic,
            p2p_path_selection: hello.p2p_traffic,
            p2p_prewarm: hello.p2p_prewarm,
            p2p_attempt: hello.p2p_attempt,
            p2p_backoff,
            ..Default::default()
        };
        wire::send(
            &mut socket,
            &visitor_auth::Ready {
                generation: PEER_GENERATION,
                p2p_traffic: capabilities.p2p_traffic,
                p2p_prewarm: capabilities.p2p_prewarm,
            },
        )
        .await?;
        Ok(Negotiated {
            socket,
            path: hello.path,
            capabilities,
            access_token,
            work: Default::default(),
        })
    })
    .await
    .context("访问者传输认证超时")?
}

fn sensitive_header(value: &str) -> Result<HeaderValue> {
    let mut header = HeaderValue::from_str(value).context("访问者认证标头格式无效")?;
    header.set_sensitive(true);
    Ok(header)
}

pub(super) struct Session<'a> {
    pub(super) path: String,
    pub(super) capabilities: ControlCapabilities,
    pub(super) expires: i64,
    pub(super) fingerprint: String,
    pub(super) device_use: DeviceUse,
    pub(super) source: SocketAddr,
    pub(super) local_port: u16,
    pub(super) p2p: &'a P2pIngress,
    pub(super) hooks: &'a ServerHooks,
}

pub(super) async fn dispatch(
    state: Arc<State>,
    socket: Socket,
    device: Client,
    request: Request,
    session: Session<'_>,
) -> Result<()> {
    let Session {
        path,
        capabilities,
        expires,
        fingerprint,
        device_use,
        source,
        local_port,
        p2p,
        hooks,
    } = session;
    match request {
        Request::P2pVisitManaged { grant, .. } => {
            let peer = p2p::Peer::authenticated(
                socket,
                device,
                fingerprint,
                (expires, source, local_port),
                &capabilities,
            );
            // 将直连协商的状态独立分配，普通中继不占用相同的调试栈空间。
            Box::pin(p2p.visitor(
                (&state, hooks),
                peer,
                &path,
                grant,
                p2p::VisitCapabilities {
                    report_traffic: capabilities.p2p_traffic,
                    replay_traffic: capabilities.p2p_traffic_replay,
                    select_path: capabilities.p2p_path_selection,
                    prewarm: capabilities.p2p_prewarm,
                    attempt: capabilities.p2p_attempt,
                },
            ))
            .await
        }
        request @ (Request::VisitManaged { .. } | Request::VisitManagedSource { .. }) => {
            let mut request = VisitRequest::from_wire(request).context("访问者请求格式无效")?;
            // 只有已登记的 Endpoint 才能转发其本地观察到的公网来源地址。
            // 普通客户端即使伪造 VisitManagedSource，也必须继续使用认证
            // 传输层的来源地址，避免绕过服务端安全组和审计归属。
            let endpoint = state.db.endpoint_is_enabled(&device.id).await?;
            let source = if endpoint {
                request.peer.unwrap_or(source)
            } else {
                // 普通客户端不能把伪造的 VisitManagedSource 写入活动会话或审计记录。
                request.peer = None;
                source
            };
            let kind = request.kind;
            let options = VisitOptions {
                request,
                hooks,
                expires,
                certificate: &fingerprint,
                device_use,
                udp_session: capabilities.udp_session,
                source,
                local_port,
                fallback: capabilities
                    .p2p_attempt
                    .filter(|_| kind == Kind::Xtcp)
                    .map(|attempt| (p2p, attempt, fingerprint.as_str())),
                p2p_backoff: capabilities.p2p_backoff.filter(|_| kind == Kind::Xtcp),
                expected: None,
            };
            Box::pin(visit(state, socket, device, &path, options)).await
        }
        _ => bail!("请求与访问者入口不匹配"),
    }
}

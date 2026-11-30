#![forbid(unsafe_code)]

//! WSS 入口按监听角色和请求路径授权。

use anyhow::{Context, Result, anyhow, bail, ensure};
use rustls::ServerConfig;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc, oneshot, watch},
    task::JoinSet,
    time::{interval, timeout},
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::handshake::server::{Request as HttpRequest, Response as HttpResponse},
};
use tunnel_pki as pki;
use tunnel_protocol::{
    CONTROL, ENROLL, Kind, PrivateKind, RELAY, Request, Response, SUBPROTOCOL, UDP_SESSION_HEADER,
    proxy_protocol,
};
use tunnel_session::{Bound, Control, DeviceUse, Pending, State, matches_provider};
use tunnel_storage::{self as store, Device, Mapping};
use tunnel_transport::{self as wire, Io, Socket};
use uuid::Uuid;

mod datagram_relay;
mod device_stream;
mod native;
mod p2p;
mod private_access;
mod public_ingress;
mod relay;
mod server_hooks;
pub use datagram_relay::RelayListeners;
pub use native::{NativeConfig, NativeIngress, PortChange, PortError};
pub use p2p::P2pIngress;
use private_access::{VisitRequest, authorize_visit};
pub use public_ingress::{HealthSnapshot, PublicEndpoints, PublicListeners};
use relay::{FlowMetrics, Mode, relay};
use server_hooks::{Admission, Event, Subject, WorkTransport};
pub use server_hooks::{HookChain, ServerHooks};
pub use tunnel_transport::TransportTokenStatus;

#[derive(Clone, Copy, Debug)]
pub enum Role {
    Enroll,
    Control,
    Relay,
    Visit,
}

impl Role {
    fn allows(self, path: &str) -> bool {
        match self {
            Self::Enroll => path == ENROLL,
            Self::Control => path == CONTROL,
            Self::Relay => path == RELAY,
            Self::Visit => tunnel_protocol::validate_path(path).is_ok(),
        }
    }
}

#[derive(Clone)]
pub struct Tls {
    enrollment: Option<Arc<ServerConfig>>,
    authenticated: Arc<ServerConfig>,
    pub expires_at: i64,
}

impl Tls {
    pub fn new(
        root: &str,
        identity: &pki::Identity,
        enrollment_client_ca: Option<&str>,
    ) -> Result<Self> {
        let enrollment = enrollment_client_ca
            .map(|ca| {
                pki::ensure_separate_client_ca(root, &identity.chain, ca)?;
                pki::server_tls(ca, identity).map(Arc::new)
            })
            .transpose()?;
        Ok(Self {
            enrollment,
            authenticated: Arc::new(pki::server_tls(root, identity)?),
            expires_at: identity.expires_at,
        })
    }
}

pub async fn run(
    listener: TcpListener,
    state: Arc<State>,
    tls: watch::Receiver<Tls>,
    role: Role,
    token: wire::TransportTokenGate,
) -> Result<()> {
    let (p2p, _) = P2pIngress::bind(None, None).await?;
    run_with_p2p(listener, state, tls, role, p2p, token).await
}

pub async fn run_with_p2p(
    listener: TcpListener,
    state: Arc<State>,
    tls: watch::Receiver<Tls>,
    role: Role,
    p2p: Arc<P2pIngress>,
    token: wire::TransportTokenGate,
) -> Result<()> {
    run_with_hooks(
        listener,
        state,
        tls,
        role,
        p2p,
        token,
        ServerHooks::default(),
    )
    .await
}

/// 启动独立入口并为控制会话应用服务端准入钩子
pub async fn run_with_hooks(
    listener: TcpListener,
    state: Arc<State>,
    tls: watch::Receiver<Tls>,
    role: Role,
    p2p: Arc<P2pIngress>,
    token: wire::TransportTokenGate,
    hooks: ServerHooks,
) -> Result<()> {
    let slots = Arc::new(Semaphore::new(1024));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            item = listener.accept() => {
                let (tcp, _) = item?;
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue; };
                let state = state.clone();
                let p2p = p2p.clone();
                let config = tls.borrow().clone();
                let token = token.clone();
                let hooks = hooks.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = accept(tcp, state, config, role, &p2p, &token, &hooks).await {
                        tracing::debug!(%error, "网关连接已结束");
                    }
                });
            }
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::error!(%error, "网关连接任务异常退出");
            },
        }
    }
}

#[derive(Default)]
struct ControlCapabilities {
    udp_session: bool,
    proxy_protocol: bool,
    p2p: bool,
    p2p_traffic: bool,
    p2p_path_selection: bool,
    p2p_attempt: Option<Uuid>,
    rotation: bool,
}

async fn accept(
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
        Role::Control | Role::Relay | Role::Visit => config.authenticated,
    };
    wire::tune_tcp(&tcp);
    let tls = timeout(
        Duration::from_secs(5),
        TlsAcceptor::from(config).accept(tcp),
    )
    .await??;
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
    let mut socket = timeout(
        Duration::from_secs(5),
        accept_hdr_async_with_config(stream, callback, Some(wire::limits())),
    )
    .await??;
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
    let expires = expires.min(server_expires);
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

async fn control(
    state: Arc<State>,
    mut socket: Socket,
    device: Device,
    fingerprint: String,
    expires: i64,
    (capabilities, device_use): (ControlCapabilities, DeviceUse),
    (source, hooks): (SocketAddr, &ServerHooks),
) -> Result<()> {
    let owner = state
        .db
        .device_owner(&device.id)
        .await?
        .context("设备未关联账号")?;
    let subject = Subject {
        state: &state,
        device: &device,
        owner: &owner,
        device_use: &device_use,
        source,
    };
    if !matches!(
        hooks.confirm(Event::Login, &mut socket, &subject).await?,
        Admission::Allowed
    ) {
        return Ok(());
    }
    ensure!(pki::now() < expires, "控制证书已过期");
    let (tx, mut rx) = mpsc::channel(32);
    let generation = Uuid::new_v4();
    let identity_generation = state
        .db
        .confirm_device_identity(&device.id, &fingerprint)
        .await?;
    let mut end_reason = "peer_closed";
    {
        let mut controls = state.controls.lock().await;
        ensure!(!device_use.is_revoked(), "设备已吊销");
        ensure!(
            controls
                .get(&device.id)
                .is_none_or(|control| control.identity_generation <= identity_generation),
            "已有更新证书的控制连接"
        );
        controls.insert(
            device.id.clone(),
            Control {
                generation,
                commands: tx,
                certificate: fingerprint.clone(),
                identity_generation,
                udp_session: capabilities.udp_session,
                proxy_protocol: capabilities.proxy_protocol,
                p2p: capabilities.p2p,
            },
        );
    }
    let mut audit = state.history.connection(
        owner.clone(),
        device.id.clone(),
        source,
        generation,
        SUBPROTOCOL,
    );
    let result = async {
        wire::send(&mut socket, &Response::Ready).await?;
        let mut tick = interval(Duration::from_secs(3));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                peer = wire::control_peer(&mut socket) => {
                    if !peer? { break; }
                }
                command = rx.recv() => {
                    let Some(command) = command else {
                        end_reason = "replaced";
                        break;
                    };
                    ensure!(pki::now() < expires, "控制证书已过期");
                    wire::send(&mut socket, &command).await?;
                }
                _ = tick.tick() => {
                    ensure!(pki::now() < expires, "控制证书已过期");
                    match hooks.confirm(Event::Heartbeat, &mut socket, &subject).await? {
                        Admission::Allowed => {}
                        Admission::Rejected => {
                            end_reason = "heartbeat_hook";
                            break;
                        }
                        Admission::PeerClosed => break,
                    }
                    if rx.is_closed() {
                        end_reason = "replaced";
                        break;
                    }
                    ensure!(pki::now() < expires, "控制证书已过期");
                    let requested = state.db.requested_device_rotation(&device.id, &fingerprint).await?;
                    let next = match requested {
                        Some(operation_id) if capabilities.rotation => Response::RotateIdentity { operation_id },
                        _ => Response::Heartbeat { rotate: requested.is_some() },
                    };
                    wire::send(&mut socket, &next).await?;
                }
            }
        }
        Ok(())
    }
    .await;
    audit.reason(if device_use.is_revoked() {
        "certificate_revoked"
    } else if pki::now() >= expires {
        "certificate_expired"
    } else if result.is_err() {
        "connection_error"
    } else {
        end_reason
    });
    let mut controls = state.controls.lock().await;
    if controls
        .get(&device.id)
        .is_some_and(|value| value.generation == generation)
    {
        controls.remove(&device.id);
    }
    result
}

struct WorkOrigin<'a> {
    hooks: &'a ServerHooks,
    source: SocketAddr,
    transport: WorkTransport,
}

async fn bind(
    state: Arc<State>,
    mut socket: Socket,
    device: Device,
    fingerprint: &str,
    ticket: Uuid,
    (expires, device_use): (i64, DeviceUse),
    origin: WorkOrigin<'_>,
) -> Result<()> {
    ensure!(device.role == "provider", "设备不能绑定工作连接");
    let mut pending = {
        let controls = state.controls.lock().await;
        let mut pending = state.pending();
        // 工作连接必须使用接收票据时的控制证书代次。
        let generation = controls
            .get(&device.id)
            .filter(|control| control.certificate == fingerprint)
            .map(|control| control.generation);
        ensure!(
            pending
                .get(&ticket)
                .is_some_and(|item| matches_provider(item, &device, generation)),
            "工作票据无效"
        );
        pending.remove(&ticket).context("工作票据已消费")?
    };
    let event = Event::Work(origin.transport);
    if origin.hooks.enabled(event) {
        let owner = tokio::select! {
            _ = pending.ready.closed() => return Ok(()),
            _ = device_use.cancelled() => return Ok(()),
            owner = state.db.device_owner(&device.id) => owner?.context("设备未关联账号")?,
        };
        let subject = Subject {
            state: &state,
            device: &device,
            owner: &owner,
            device_use: &device_use,
            source: origin.source,
        };
        let admission = tokio::select! {
            _ = pending.ready.closed() => return Ok(()),
            admission = origin.hooks.confirm(event, &mut socket, &subject) => admission?,
        };
        if !matches!(admission, Admission::Allowed) {
            return Ok(());
        }
        let controls = state.controls.lock().await;
        // 插件等待期间上游控制会话可能已重连，旧票据不能绑定到新会话
        ensure!(
            controls.get(&device.id).is_some_and(|control| {
                control.generation == pending.control_generation
                    && control.certificate == fingerprint
            }),
            "工作票据的控制会话已结束"
        );
        ensure!(
            !device_use.is_revoked() && pki::now() < expires,
            "工作连接的设备认证已失效"
        );
    }
    if pending.ready.is_closed() {
        return Ok(());
    }
    wire::send(&mut socket, &Response::Ready).await?;
    pending
        .ready
        .send(Bound {
            socket,
            expires,
            device_use,
        })
        .map_err(|_| anyhow!("访问方已结束"))
}

struct VisitOptions<'a> {
    request: VisitRequest,
    expires: i64,
    device_use: DeviceUse,
    udp_session: bool,
    source: IpAddr,
    local_port: u16,
    fallback: Option<(&'a P2pIngress, Uuid, &'a str)>,
}

async fn visit(
    state: Arc<State>,
    mut socket: Socket,
    device: Device,
    path: &str,
    options: VisitOptions<'_>,
) -> Result<()> {
    let VisitOptions {
        request,
        expires,
        udp_session,
        source,
        local_port,
        device_use,
        fallback,
    } = options;
    let guard = state.mapping_gate.read().await;
    let (mapping, owner) =
        match authorize_visit(&state, &device, path, &request, source, local_port).await? {
            Ok(route) => route,
            Err(message) => {
                drop(guard);
                return wire::send(
                    &mut socket,
                    &Response::Error {
                        message: message.into(),
                    },
                )
                .await;
            }
        };
    let require_udp_session = matches!(
        &request,
        VisitRequest::Private {
            kind: PrivateKind::Sudp,
            ..
        }
    );
    let kind = request.transport();
    let (mut route, traffic) = state.watch_visitor_route(&owner, path, &device.id).await;
    let bandwidth = state.route_bandwidth(&owner, path).await;
    drop(guard);
    let bandwidth_defaults = if mapping.kind == "xtcp" {
        None
    } else {
        Some(state.provider_bandwidth(&mapping.provider).await)
    };
    let account = state.traffic(&owner).await;
    let device_traffic = state
        .history
        .device_traffic(&owner, &mapping.provider)
        .await;
    let metrics = FlowMetrics::new(&account, &traffic, &device_traffic);
    tokio::select! {
        biased;
        _ = route.cancelled() => Ok(()),
        _ = device_use.cancelled() => Ok(()),
        result = async {
            let (provider, mode) = match request_work(&state, &mapping, kind, udp_session, require_udp_session).await {
                Ok(value) => value,
                Err(error) => {
                    traffic.record_failed_attempt();
                    tracing::debug!(%error, "无法准备工作连接");
                    return wire::send(&mut socket, &Response::Error {
                        message: "内网目标当前不可用".into(),
                    }).await;
                }
            };
            let ready = if mode == Mode::UdpSession { Response::ReadyDatagrams } else { Response::Ready };
            wire::send(&mut socket, &ready).await?;
            if let Some((p2p, attempt, fingerprint)) = fallback {
                p2p.relay_ready(attempt, &owner, path, &device.id, fingerprint);
            }
            tokio::select! {
                biased;
                _ = provider.device_use.cancelled() => Ok(()),
                result = relay(
                    metrics, socket, provider.socket, mode, expires.min(provider.expires),
                    bandwidth.connection_with_defaults(bandwidth_defaults.as_deref()),
                ) => result,
            }
        } => result,
    }
}

async fn request_work(
    state: &State,
    mapping: &Mapping,
    kind: Kind,
    requested_udp_session: bool,
    require_udp_session: bool,
) -> Result<(Bound, Mode)> {
    request_work_with_proxy(
        state,
        mapping,
        kind,
        requested_udp_session,
        require_udp_session,
        None,
    )
    .await
}

async fn request_work_with_proxy(
    state: &State,
    mapping: &Mapping,
    kind: Kind,
    requested_udp_session: bool,
    require_udp_session: bool,
    addresses: Option<(SocketAddr, SocketAddr)>,
) -> Result<(Bound, Mode)> {
    let ticket = Uuid::new_v4();
    let _cleanup = WorkTicket { state, ticket };
    let (ready, wait) = oneshot::channel();
    let target = mapping.target.parse()?;
    let mode;
    {
        let controls = state.controls.lock().await;
        let provider = controls.get(&mapping.provider).context("设备未上线")?;
        mode = match kind {
            Kind::Tcp => Mode::Tcp,
            Kind::Udp if requested_udp_session && provider.udp_session => Mode::UdpSession,
            Kind::Udp => Mode::UdpSingle,
        };
        ensure!(
            !require_udp_session || mode == Mode::UdpSession,
            "提供端不支持 UDP 会话"
        );
        let command = if let Some(version) = mapping.proxy_protocol {
            ensure!(
                kind == Kind::Tcp && provider.proxy_protocol,
                "提供端不支持 PROXY 协议 TCP"
            );
            let (source, destination) = addresses.context("缺少原生 TCP 接入地址")?;
            Response::OpenProxyTcp {
                ticket,
                target,
                version,
                source,
                destination,
            }
        } else if mode == Mode::UdpSession {
            Response::OpenDatagrams { ticket, target }
        } else {
            Response::Open {
                ticket,
                target,
                kind,
            }
        };
        state.pending().insert(
            ticket,
            Pending {
                device: mapping.provider.clone(),
                control_generation: provider.generation,
                ready,
            },
        );
        if provider.commands.try_send(command).is_err() {
            bail!("控制连接当前不可用");
        }
    }
    let mut bound = timeout(Duration::from_secs(8), wait).await??;
    let response: Response = wire::receive(&mut bound.socket).await?;
    ensure!(matches!(response, Response::Ready), "目标连接失败");
    Ok((bound, mode))
}

struct WorkTicket<'a> {
    state: &'a State,
    ticket: Uuid,
}

impl Drop for WorkTicket<'_> {
    fn drop(&mut self) {
        // 停用映射或访问端取消工作请求时立即清除未消费票据。
        self.state.pending().remove(&self.ticket);
    }
}

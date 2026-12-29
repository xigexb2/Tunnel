//! TCP/TLS 与 WS 内层 TLS 工作中继的分离监听及限额

use super::{
    ServerHooks, Tls, WorkOrigin, WorkTransport, bind, device_stream, global_security_allows,
    work::RelayStream,
    work_mux::{self, AuthorizedWork, WorkSession},
};
use anyhow::{Context, Result, bail, ensure};
use std::{future::pending, net::SocketAddr, sync::Arc};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{ErrorResponse, Request as HttpRequest, Response as HttpResponse},
        http::{HeaderMap, HeaderValue, StatusCode, header::AUTHORIZATION},
    },
};
use tunnel_pki as pki;
use tunnel_protocol::{
    PEER_GENERATION, RELAY, binary::envelope::Protocol, relay_auth, snapshot::WorkBinding,
};
use tunnel_session::{DeviceUse, State};
use tunnel_storage::SecurityProtocol;
use tunnel_storage::{self as store, Client};
use tunnel_transport::{self as wire, Io, Socket, TransportTokenGate, WsByteStream};

const PREAUTH_LIMIT: usize = 128;
const STREAM_LIMIT: usize = 1024;

/// 专用 TCP/TLS 与 WebSocket 内层 TLS 中继监听器
pub struct StreamRelayListeners {
    tcp_tls: Option<TcpListener>,
    ws_tls: Option<TcpListener>,
}

impl StreamRelayListeners {
    /// 绑定存在配置的端口，绑定失败时释放已获取的监听套接字
    pub async fn bind(tcp_tls: Option<SocketAddr>, ws_tls: Option<SocketAddr>) -> Result<Self> {
        Ok(Self {
            tcp_tls: bind_listener(tcp_tls, "TCP/TLS 工作中继").await?,
            ws_tls: bind_listener(ws_tls, "WS 内层 TLS 工作中继").await?,
        })
    }

    /// 运行已绑定的入口，证书更新只影响其后接受的新连接
    pub async fn run(
        self,
        state: Arc<State>,
        mut config: watch::Receiver<Tls>,
        token: TransportTokenGate,
        hooks: ServerHooks,
    ) -> Result<()> {
        let preauth_slots = Arc::new(Semaphore::new(PREAUTH_LIMIT));
        let work_slots = Arc::new(Semaphore::new(STREAM_LIMIT));
        let mut tasks = JoinSet::new();
        let mut tls = relay_tls(&config.borrow());
        loop {
            tokio::select! {
                changed = config.changed() => {
                    changed.context("中继证书发布通道已结束")?;
                    tls = relay_tls(&config.borrow_and_update());
                }
                result = accept(&self.tcp_tls, &self.ws_tls) => {
                    let (tcp, source, transport) = result?;
                    let local_port = tcp.local_addr()?.port();
                    if !global_security_allows(&state, source.ip(), SecurityProtocol::Tcp, local_port).await? {
                        tracing::debug!(source = %source, local_port, "全局安全组拒绝专用中继入口连接");
                        continue;
                    }
                    let Ok(preauth) = preauth_slots.clone().try_acquire_owned() else { continue; };
                    let Ok(permit) = work_slots.clone().try_acquire_owned() else { continue; };
                    let state = state.clone();
                    let tls = tls.clone();
                    let token = token.clone();
                    let hooks = hooks.clone();
                    tasks.spawn(async move {
                        let outcome = async {
                            wire::tune_relay_tcp(&tcp, state.relay_tcp_keepalive_secs);
                            let session = timeout(state.relay_handshake_timeout, authenticate(tcp, &state, &tls, &token, transport, permit)).await??;
                            drop(preauth);
                            serve_authenticated(state, session, &token, (hooks, source, transport)).await
                        }.await;
                        if let Err(error) = outcome {
                            tracing::debug!(%error, "原生中继连接已结束");
                        }
                    });
                }
                Some(result) = tasks.join_next() => if let Err(error) = result {
                    tracing::error!(%error, "原生中继任务异常退出");
                },
            }
        }
    }
}

fn relay_tls(tls: &Tls) -> (TlsAcceptor, i64) {
    let mut config = (*tls.authenticated).clone();
    config.alpn_protocols = vec![relay_auth::TLS_ALPN.to_vec()];
    (TlsAcceptor::from(Arc::new(config)), tls.expires_at)
}

async fn bind_listener(address: Option<SocketAddr>, name: &str) -> Result<Option<TcpListener>> {
    let Some(address) = address else {
        return Ok(None);
    };
    let listener = TcpListener::bind(address)
        .await
        .with_context(|| format!("绑定{name}入口"))?;
    tracing::info!(address = %listener.local_addr()?, name, "工作中继入口已启动");
    Ok(Some(listener))
}

async fn accept(
    tcp_tls: &Option<TcpListener>,
    ws_tls: &Option<TcpListener>,
) -> Result<(TcpStream, SocketAddr, WorkTransport)> {
    async fn stream(listener: &Option<TcpListener>) -> Result<(TcpStream, SocketAddr)> {
        match listener {
            Some(listener) => Ok(wire::accept_tcp(listener).await?),
            None => pending().await,
        }
    }
    tokio::select! {
        result = stream(tcp_tls) => {
            let (tcp, address) = result?;
            Ok((tcp, address, WorkTransport::TcpTls))
        }
        result = stream(ws_tls) => {
            let (tcp, address) = result?;
            Ok((tcp, address, WorkTransport::WsTls))
        }
    }
}

struct Session {
    socket: Socket,
    device: Client,
    device_use: DeviceUse,
    fingerprint: String,
    expires: i64,
    authorization: HeaderMap,
    features: relay_auth::RelayFeatures,
}

async fn authenticate(
    tcp: TcpStream,
    state: &State,
    (acceptor, server_expires): &(TlsAcceptor, i64),
    token: &TransportTokenGate,
    transport: WorkTransport,
    permit: OwnedSemaphorePermit,
) -> Result<Session> {
    ensure!(*server_expires > pki::now(), "服务端证书已过期");
    let carrier = if matches!(transport, WorkTransport::WsTls) {
        accept_ws(tcp).await?
    } else {
        Box::new(tcp) as Box<dyn Io>
    };
    let tls = acceptor.accept(carrier).await?;
    let connection = tls.get_ref().1;
    ensure!(
        connection.alpn_protocol() == Some(relay_auth::TLS_ALPN),
        "未协商原生中继 TLS 应用协议"
    );
    let cert = connection
        .peer_certificates()
        .and_then(|chain| chain.first())
        .context("中继缺少设备证书")?;
    let fingerprint = pki::fingerprint(cert.as_ref());
    // 先登记吊销信号，避免旧证书通过校验后跨越并发密钥轮换。
    let device_use = device_stream::certificate_use(state, &fingerprint, false).await?;
    let (device, expires) = store::authorize(&state.db, &fingerprint).await?;
    let socket = Socket::native(Box::new(device_stream::DeviceStream::new(
        Box::new(RelayStream::new(tls, permit)),
        device_use.clone(),
    )))
    .with_protocol(Protocol::Relay);
    authenticate_socket(
        socket,
        device,
        device_use,
        fingerprint,
        expires.min(*server_expires),
        token,
    )
    .await
}

/// 先区分 TLS 与外层 WebSocket，TLS 内的 ALPN 再选择中继协议。
pub(super) async fn accept_carrier(tcp: TcpStream) -> Result<(Box<dyn Io>, bool)> {
    let mut prefix = [0];
    ensure!(tcp.peek(&mut prefix).await? != 0, "工作中继连接已关闭");
    match prefix[0] {
        0x16 => Ok((Box::new(tcp), false)),
        b'G' => Ok((accept_ws(tcp).await?, true)),
        _ => bail!("工作中继入口需要 TLS 或 WebSocket Upgrade"),
    }
}

async fn accept_ws(tcp: TcpStream) -> Result<Box<dyn Io>> {
    let outer = accept_hdr_async_with_config(
        Box::new(tcp) as Box<dyn Io>,
        outer_handshake,
        Some(wire::limits()),
    )
    .await?;
    Ok(Box::new(WsByteStream::new(outer)))
}

pub(super) async fn serve_shared(
    state: Arc<State>,
    stream: Box<dyn Io>,
    fingerprint: String,
    device_use: DeviceUse,
    server_expires: i64,
    token: &TransportTokenGate,
    (hooks, source, transport): (&ServerHooks, SocketAddr, WorkTransport),
) -> Result<()> {
    let (device, expires) = store::authorize(&state.db, &fingerprint).await?;
    let session = timeout(
        state.relay_handshake_timeout,
        authenticate_socket(
            Socket::native(stream).with_protocol(Protocol::Relay),
            device,
            device_use,
            fingerprint,
            expires.min(server_expires),
            token,
        ),
    )
    .await??;
    serve_authenticated(state, session, token, (hooks.clone(), source, transport)).await
}

async fn authenticate_socket(
    mut socket: Socket,
    device: Client,
    device_use: DeviceUse,
    fingerprint: String,
    expires: i64,
    token: &TransportTokenGate,
) -> Result<Session> {
    let hello: relay_auth::Hello = wire::receive(&mut socket).await?;
    let mut headers = HeaderMap::new();
    let mut authorization = HeaderValue::from_str(&hello.authorization)?;
    authorization.set_sensitive(true);
    headers.insert(AUTHORIZATION, authorization);
    ensure!(token.authorizes(&headers), "中继认证失败");
    wire::check_generation(hello.generation)?;
    wire::send(
        &mut socket,
        &relay_auth::Ready {
            generation: PEER_GENERATION,
            features: hello.features,
        },
    )
    .await?;
    Ok(Session {
        socket: socket.with_relay_compression(hello.features.compression),
        device,
        device_use,
        fingerprint,
        expires,
        authorization: headers,
        features: hello.features,
    })
}

async fn serve_authenticated(
    state: Arc<State>,
    session: Session,
    token: &TransportTokenGate,
    (hooks, source, transport): (ServerHooks, SocketAddr, WorkTransport),
) -> Result<()> {
    if session.features.multiplex {
        return work_mux::serve(
            state,
            session.socket,
            token,
            WorkSession {
                identity: AuthorizedWork {
                    device: session.device,
                    fingerprint: session.fingerprint,
                    device_use: session.device_use,
                    expires: session.expires,
                },
                authorization: session.authorization,
                compression: session.features.compression,
                hooks,
                source,
                transport,
            },
        )
        .await;
    }
    let mut socket = session.socket;
    let binding = {
        let _waiting = state.work_metrics.relay.waiting(transport.protocol());
        WorkBinding::from_request(wire::receive(&mut socket).await?)
            .context("原生中继只接受工作连接绑定")?
    };
    ensure!(token.authorizes(&session.authorization), "中继认证已经失效");
    ensure!(
        pki::now() < session.expires && !session.device_use.is_revoked(),
        "中继设备认证已经失效"
    );
    bind(
        state,
        socket,
        session.device,
        &session.fingerprint,
        binding,
        (session.expires, session.device_use),
        WorkOrigin {
            hooks: &hooks,
            source,
            transport,
        },
    )
    .await
}

#[expect(clippy::result_large_err)]
fn outer_handshake(
    req: &HttpRequest,
    mut response: HttpResponse,
) -> Result<HttpResponse, ErrorResponse> {
    let entries = req.headers().get_all("sec-websocket-protocol");
    let mut values = entries.iter();
    if req.uri().path() != RELAY
        || req.uri().query().is_some()
        || values
            .next()
            .is_none_or(|value| value != relay_auth::OUTER_WS_PROTOCOL)
        || values.next().is_some()
    {
        let mut response = ErrorResponse::new(None);
        *response.status_mut() = StatusCode::FORBIDDEN;
        return Err(response);
    }
    response.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(relay_auth::OUTER_WS_PROTOCOL),
    );
    Ok(response)
}

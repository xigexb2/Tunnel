//! 公网 HTTP/3 终止使用同一套 HTTP 路由授权和业务转发。

use super::{IngressPeer, PublicIngress, WebTransport, http};
use anyhow::{Context, Result, ensure};
use h3::{error::Code, server::RequestResolver};
use hyper::{Response, Version, body::Bytes};
use quinn::{
    Connection, Endpoint, EndpointConfig, Runtime, TokioRuntime, TransportConfig,
    crypto::rustls::{HandshakeData, QuicServerConfig},
};
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{sync::Semaphore, task::JoinSet, time::timeout};
use tunnel_storage::{SecurityProtocol, normalize_public_host};

mod admin;
mod body;
mod certificates;
mod message;
mod socket;
pub use admin::AdminHttp3;
pub use body::RequestBody;
pub(super) use certificates::Registry as CertificateRegistry;
use message::{request_length, send_response};
use socket::ReleasableSocket;

const MAX_CONNECTIONS: usize = 512;
const MAX_REQUESTS_PER_CONNECTION: u16 = 32;
const MAX_REQUESTS_PER_SESSION: u32 = 8192;
const MAX_REQUESTS: usize = 1024;
const MAX_FIELD_SECTION_SIZE: u64 = 32 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECTION_LIFETIME: u64 = 3600;
type Incoming = RequestResolver<h3_quinn::Connection, Bytes>;
type ResponseStream = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

pub(super) struct Listener {
    endpoint: Endpoint,
    socket: Arc<ReleasableSocket>,
    local: SocketAddr,
}

pub(super) struct Limits {
    connections: Arc<Semaphore>,
    requests: Arc<Semaphore>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            requests: Arc::new(Semaphore::new(MAX_REQUESTS)),
        }
    }
}

impl Listener {
    pub(super) fn bind(address: SocketAddr) -> Result<Self> {
        let (endpoint, socket) = bind_endpoint(address, &certificates::tls(Arc::default()))?;
        let local = endpoint.local_addr()?;
        tracing::info!(address = %local, "HTTP/3 业务入口已绑定");
        Ok(Self {
            endpoint,
            socket,
            local,
        })
    }

    pub(super) fn address(&self) -> SocketAddr {
        self.local
    }

    pub(super) async fn run(self, routing: Arc<PublicIngress>) -> Result<()> {
        let registry = CertificateRegistry::new()?;
        tokio::try_join!(
            registry.refresh(&routing.state, routing.endpoints.certificates().cloned()),
            self.accept(routing.clone(), &registry, Arc::default(), None),
        )?;
        Ok(())
    }

    pub(super) async fn run_web(
        self,
        routing: Arc<PublicIngress>,
        registry: Arc<CertificateRegistry>,
        limits: Arc<Limits>,
    ) -> Result<()> {
        self.accept(routing, &registry, limits, Some(WebTransport::Http3))
            .await
    }

    async fn accept(
        &self,
        routing: Arc<PublicIngress>,
        registry: &CertificateRegistry,
        limits: Arc<Limits>,
        web: Option<WebTransport>,
    ) -> Result<()> {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                Some(result) = tasks.join_next() => if let Err(error) = result {
                    tracing::error!(%error, "HTTP/3 业务任务异常退出");
                },
                incoming = self.endpoint.accept() => {
                    let incoming = incoming.context("HTTP/3 业务入口已关闭")?;
                    // 先验证回程地址，再分配 QUIC 握手和应用任务。
                    if incoming.may_retry() {
                        if let Err(error) = incoming.retry() {
                            tracing::debug!(%error, "无法验证 HTTP/3 客户端地址");
                        }
                        continue;
                    }
                    let Ok(permit) = limits.connections.clone().try_acquire_owned() else {
                        incoming.refuse();
                        continue;
                    };
                    // 每次握手固定使用同一份证书快照。
                    let current = registry.current();
                    if !current.snapshot.fresh() {
                        incoming.refuse();
                        continue;
                    }
                    let connecting = match incoming.accept_with(current.config.clone()) {
                        Ok(connecting) => connecting,
                        Err(error) => {
                            tracing::debug!(%error, "HTTP/3 业务握手未接受");
                            continue;
                        }
                    };
                    let routing = routing.clone();
                    let requests = limits.requests.clone();
                    let local = self.local;
                    tasks.spawn(async move {
                        let _permit = permit;
                        let result = async {
                            let connection = timeout(HANDSHAKE_TIMEOUT, connecting).await??;
                            let snapshot = current.snapshot.clone();
                            drop(current);
                            serve(connection, local, snapshot, routing, requests, web).await
                        }.await;
                        if let Err(error) = result {
                            tracing::debug!(%error, "HTTP/3 业务连接已结束");
                        }
                    });
                }
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.endpoint.close(0_u8.into(), b"");
        self.socket.release();
    }
}

fn bind_endpoint(
    address: SocketAddr,
    tls: &rustls::ServerConfig,
) -> Result<(Endpoint, Arc<ReleasableSocket>)> {
    let socket = tunnel_transport::bind_udp(address)
        .with_context(|| format!("绑定 HTTP/3 入口 {address}"))?;
    let runtime = Arc::new(TokioRuntime);
    let socket = ReleasableSocket::new(runtime.wrap_udp_socket(socket)?);
    let endpoint = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        Some(server_config(tls)?),
        socket.clone(),
        runtime,
    )
    .context("初始化 HTTP/3 入口")?;
    Ok((endpoint, socket))
}

fn server_config(tls: &rustls::ServerConfig) -> Result<quinn::ServerConfig> {
    let mut tls = tls.clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = 0;
    let mut transport = TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(MAX_REQUESTS_PER_CONNECTION.into())
        .max_concurrent_uni_streams(16_u8.into())
        .stream_receive_window((64_u32 * 1024).into())
        .receive_window((512_u32 * 1024).into())
        .send_window(512 * 1024)
        .max_idle_timeout(Some(Duration::from_secs(60).try_into()?))
        .datagram_receive_buffer_size(None);
    let crypto = QuicServerConfig::try_from(tls)?;
    let mut options = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    options
        .transport_config(Arc::new(transport))
        .migration(false);
    Ok(options)
}

async fn serve(
    connection: Connection,
    local: SocketAddr,
    snapshot: Arc<certificates::Snapshot>,
    routing: Arc<PublicIngress>,
    limits: Arc<Semaphore>,
    web: Option<WebTransport>,
) -> Result<()> {
    let handshake = connection
        .handshake_data()
        .context("HTTP/3 TLS 缺少握手信息")?
        .downcast::<HandshakeData>()
        .map_err(|_| anyhow::anyhow!("HTTP/3 TLS 握手信息格式无效"))?;
    let name = handshake
        .server_name
        .as_deref()
        .context("HTTP/3 要求 TLS SNI")?;
    let name: Arc<str> = normalize_public_host(name)?.into();
    let expires = snapshot
        .expires_at(&name)
        .context("HTTP/3 域名证书不可用")?;
    drop(snapshot);
    let peer = IngressPeer {
        source: connection.remote_address(),
        destination: SocketAddr::new(connection.local_ip().unwrap_or(local.ip()), local.port()),
        actual_local_port: local.port(),
        protocol: SecurityProtocol::Https,
        web,
    };
    serve_requests(connection, peer.source, expires, limits, move |incoming| {
        let routing = routing.clone();
        let name = name.clone();
        async move { request(incoming, peer, &routing, &name).await }
    })
    .await
}

async fn serve_requests<F, Fut>(
    connection: Connection,
    peer: SocketAddr,
    expires: i64,
    limits: Arc<Semaphore>,
    handle: F,
) -> Result<()>
where
    F: Fn(Incoming) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let max_secs =
        (expires.saturating_sub(tunnel_pki::now()).max(0) as u64).min(CONNECTION_LIFETIME);
    let result = timeout(Duration::from_secs(max_secs), async {
        let mut builder = h3::server::builder();
        builder.max_field_section_size(MAX_FIELD_SECTION_SIZE);
        let mut http = timeout(
            HANDSHAKE_TIMEOUT,
            builder.build(h3_quinn::Connection::new(connection.clone())),
        )
        .await??;
        let mut tasks = JoinSet::new();
        let mut remaining = MAX_REQUESTS_PER_SESSION;
        loop {
            tokio::select! {
                incoming = http.accept(), if remaining != 0 && tasks.len() < usize::from(MAX_REQUESTS_PER_CONNECTION) => {
                    let Some(incoming) = incoming? else { break; };
                    // 限制同一连接累计请求，覆盖读取请求头超时和过载丢弃。
                    remaining -= 1;
                    ensure!(connection.remote_address() == peer, "HTTP/3 来源地址已改变");
                    let Ok(permit) = limits.clone().try_acquire_owned() else {
                        connection.close(quinn::VarInt::from_u32(Code::H3_EXCESSIVE_LOAD.value() as u32), b"");
                        break;
                    };
                    let request = handle(incoming);
                    tasks.spawn(async move {
                        let _permit = permit;
                        if let Err(error) = request.await {
                            tracing::debug!(%error, "HTTP/3 工作流结束");
                        }
                    });
                }
                Some(result) = tasks.join_next() => if let Err(error) = result {
                    tracing::error!(%error, "HTTP/3 工作流任务异常退出");
                },
                else => break,
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await;
    connection.close(
        quinn::VarInt::from_u32(Code::H3_NO_ERROR.value() as u32),
        b"",
    );
    result.context("HTTP/3 连接到达最长寿命")?
}

async fn request(
    resolver: Incoming,
    peer: IngressPeer,
    routing: &PublicIngress,
    name: &str,
) -> Result<()> {
    let (mut request, stream) = timeout(IO_TIMEOUT, resolver.resolve_request()).await??;
    *request.version_mut() = Version::HTTP_3;
    let (mut reply, input) = stream.split();
    let result = async {
        let length = match request_length(&request) {
            Ok(length) => length,
            Err(status) => {
                timeout(
                    IO_TIMEOUT,
                    reply.send_response(Response::builder().status(status).body(())?),
                )
                .await??;
                return Ok::<_, anyhow::Error>(());
            }
        };
        let body = RequestBody::new(input, length);
        let mut response = http::proxy_secure(request.map(|()| body), peer, routing, name).await;
        if let Some(access) = response.extensions_mut().remove::<http::RouteAccess>() {
            // QUIC 流控可能暂停发送，等待写入时也要响应路由撤权。
            tokio::select! {
                biased;
                _ = access.revoked() => anyhow::bail!("HTTP/3 路由授权已撤销"),
                result = send_response(&mut reply, response, IO_TIMEOUT) => result,
            }
        } else {
            send_response(&mut reply, response, IO_TIMEOUT).await
        }
    }
    .await;
    if let Err(error) = result {
        reply.stop_stream(Code::H3_INTERNAL_ERROR);
        return Err(error);
    }
    timeout(IO_TIMEOUT, reply.finish()).await??;
    Ok(())
}

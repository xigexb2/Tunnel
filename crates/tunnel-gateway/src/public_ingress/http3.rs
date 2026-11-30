//! 公网 HTTP/3 终止使用同一套 HTTP 路由授权和业务转发。

use super::{IngressPeer, PublicIngress, http, https::identity};
use anyhow::{Context, Result, ensure};
use h3::{error::Code, server::RequestResolver};
use http_body_util::BodyExt;
use hyper::{
    Method, Request, Response, StatusCode, Version,
    body::Bytes,
    header::{self, HeaderMap, HeaderName},
};
use quinn::{
    Connection, Endpoint, EndpointConfig, Runtime, TokioRuntime, TransportConfig,
    crypto::rustls::{HandshakeData, QuicServerConfig},
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
use tunnel_storage::{SecurityProtocol, normalize_public_host};

mod body;
mod socket;
use body::RequestBody;
use socket::ReleasableSocket;

const MAX_CONNECTIONS: usize = 512;
const MAX_REQUESTS_PER_CONNECTION: u16 = 32;
const MAX_REQUESTS_PER_SESSION: u32 = 8192;
const MAX_REQUESTS: usize = 1024;
const MAX_FIELD_SECTION_SIZE: u64 = 32 * 1024;
const MAX_HEADERS: usize = 96;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECTION_LIFETIME: u64 = 3600;
type Incoming = RequestResolver<h3_quinn::Connection, Bytes>;
type ResponseStream = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

pub(super) struct Listener {
    endpoint: Endpoint,
    socket: Arc<ReleasableSocket>,
    local: SocketAddr,
    certificates: Arc<identity::PublicCertificates>,
}

impl Listener {
    pub(super) async fn bind(
        address: SocketAddr,
        certificates: Arc<identity::PublicCertificates>,
    ) -> Result<Self> {
        let initial = certificates.initial().await?;
        let socket = std::net::UdpSocket::bind(address)
            .with_context(|| format!("绑定 HTTP/3 业务入口 {address}"))?;
        let runtime = Arc::new(TokioRuntime);
        let socket = ReleasableSocket::new(runtime.wrap_udp_socket(socket)?);
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server_config(&initial)?),
            socket.clone(),
            runtime,
        )
        .context("初始化 HTTP/3 业务入口")?;
        let local = endpoint.local_addr()?;
        tracing::info!(address = %local, "HTTP/3 业务入口已绑定");
        Ok(Self {
            endpoint,
            socket,
            local,
            certificates,
        })
    }

    pub(super) fn address(&self) -> SocketAddr {
        self.local
    }

    pub(super) async fn run(self, routing: Arc<PublicIngress>) -> Result<()> {
        self.accept(routing, self.certificates.subscribe()).await
    }

    async fn accept(
        &self,
        routing: Arc<PublicIngress>,
        mut current: watch::Receiver<Option<identity::Generation>>,
    ) -> Result<()> {
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let requests = Arc::new(Semaphore::new(MAX_REQUESTS));
        let mut tasks = JoinSet::new();
        let lease = self.certificates.lease(identity::Lane::Http3);
        let initial = current
            .borrow_and_update()
            .clone()
            .context("HTTP/3 公网证书尚未加载")?;
        self.endpoint
            .set_server_config(Some(server_config(&initial)?));
        lease.applied(&initial);
        let mut expires = initial.expires_at;
        loop {
            tokio::select! {
                biased;
                changed = current.changed() => {
                    changed.context("HTTP/3 证书发布已停止")?;
                    let next = current.borrow_and_update().clone().context("HTTP/3 公网证书尚未加载")?;
                    self.endpoint.set_server_config(Some(server_config(&next)?));
                    expires = next.expires_at;
                    lease.applied(&next);
                }
                incoming = self.endpoint.accept() => {
                    let incoming = incoming.context("HTTP/3 业务入口已关闭")?;
                    // 先验证回程地址，再分配 QUIC 握手和应用任务。
                    if incoming.may_retry() {
                        if let Err(error) = incoming.retry() {
                            tracing::debug!(%error, "无法验证 HTTP/3 客户端地址");
                        }
                        continue;
                    }
                    let Ok(permit) = connections.clone().try_acquire_owned() else {
                        incoming.refuse();
                        continue;
                    };
                    // 在监听循环中固定握手所用配置及其截止时间。
                    if expires <= tunnel_pki::now() {
                        incoming.refuse();
                        continue;
                    }
                    let connecting = match incoming.accept() {
                        Ok(connecting) => connecting,
                        Err(error) => {
                            tracing::debug!(%error, "HTTP/3 业务握手未接受");
                            continue;
                        }
                    };
                    let routing = routing.clone();
                    let requests = requests.clone();
                    let local = self.local;
                    tasks.spawn(async move {
                        let _permit = permit;
                        let result = async {
                            let connection = timeout(HANDSHAKE_TIMEOUT, connecting).await??;
                            serve(connection, local, expires, routing, requests).await
                        }.await;
                        if let Err(error) = result {
                            tracing::debug!(%error, "HTTP/3 业务连接已结束");
                        }
                    });
                }
                Some(result) = tasks.join_next() => if let Err(error) = result {
                    tracing::error!(%error, "HTTP/3 业务任务异常退出");
                },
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

fn server_config(identity: &identity::Generation) -> Result<quinn::ServerConfig> {
    let mut tls = (*identity.config).clone();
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
    expires: i64,
    routing: Arc<PublicIngress>,
    limits: Arc<Semaphore>,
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
    let peer = IngressPeer {
        source: connection.remote_address(),
        destination: SocketAddr::new(connection.local_ip().unwrap_or(local.ip()), local.port()),
        actual_local_port: local.port(),
        protocol: SecurityProtocol::Https,
    };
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
                    ensure!(connection.remote_address() == peer.source, "HTTP/3 来源地址已改变");
                    let Ok(permit) = limits.clone().try_acquire_owned() else {
                        connection.close(quinn::VarInt::from_u32(Code::H3_EXCESSIVE_LOAD.value() as u32), b"");
                        break;
                    };
                    let routing = routing.clone();
                    let name = name.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        if let Err(error) = request(incoming, peer, &routing, &name).await {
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
    result.context("HTTP/3 业务连接到达最长寿命")?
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
                result = send_response(&mut reply, response) => result,
            }
        } else {
            send_response(&mut reply, response).await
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

fn request_length(request: &Request<()>) -> std::result::Result<Option<u64>, StatusCode> {
    let headers = request.headers();
    if headers.len() > MAX_HEADERS
        || connection_headers(headers)
        || headers.get_all(header::TE).iter().any(|value| {
            !value
                .as_bytes()
                .trim_ascii()
                .eq_ignore_ascii_case(b"trailers")
        })
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if request.method() == Method::CONNECT {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if headers.contains_key(header::EXPECT) {
        return Err(StatusCode::EXPECTATION_FAILED);
    }
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(length) = lengths.next() else {
        return Ok(None);
    };
    if lengths.next().is_some()
        || length.as_bytes().is_empty()
        || !length.as_bytes().iter().all(u8::is_ascii_digit)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    length
        .to_str()
        .ok()
        .and_then(|length| length.parse().ok())
        .map(Some)
        .ok_or(StatusCode::BAD_REQUEST)
}

fn connection_headers(headers: &HeaderMap) -> bool {
    [
        header::CONNECTION,
        header::UPGRADE,
        header::TRANSFER_ENCODING,
        HeaderName::from_static("keep-alive"),
    ]
    .iter()
    .any(|name| headers.contains_key(name))
        || headers.contains_key("proxy-connection")
}

async fn send_response(
    stream: &mut ResponseStream,
    response: Response<http::ProxyBody>,
) -> Result<()> {
    let (mut parts, mut body) = response.into_parts();
    for name in [
        header::CONNECTION,
        header::UPGRADE,
        header::TRANSFER_ENCODING,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
    ] {
        parts.headers.remove(name);
    }
    timeout(
        IO_TIMEOUT,
        stream.send_response(Response::from_parts(parts, ())),
    )
    .await??;
    while let Some(frame) = timeout(IO_TIMEOUT, body.frame()).await? {
        match frame.map_err(anyhow::Error::from_boxed)?.into_data() {
            Ok(data) => {
                timeout(IO_TIMEOUT, stream.send_data(data)).await??;
            }
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    timeout(IO_TIMEOUT, stream.send_trailers(trailers)).await??;
                }
            }
        }
    }
    Ok(())
}

//! HTTP 入口按请求解析映射，并通过独立工作连接流式转发

use super::{IngressPeer, PublicIngress, basic, work::PublicStream};
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode, Version,
    body::{Body, Bytes},
    header::{ALT_SVC, AUTHORIZATION, CONNECTION, EXPECT, HeaderValue, LOCATION, WWW_AUTHENTICATE},
    upgrade::{self, OnUpgrade},
};
use hyper_util::rt::TokioIo;
use std::{
    error::Error,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::copy_bidirectional,
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
use tunnel_storage::{SecurityProtocol, normalize_public_host};

mod body;
mod headers;
mod server;
use body::{AbortDriver, ProxyStream};
pub(super) use server::{Alpn, serve};

const MAX_CONNECTIONS: usize = 512;
const MAX_BUFFER: usize = 32 * 1024;
const MAX_HEADERS: usize = 96;
const HEAD_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) type ProxyError = Box<dyn Error + Send + Sync>;
pub(super) type ProxyBody = UnsyncBoxBody<Bytes, ProxyError>;
pub(super) type ProxyResponse = Response<ProxyBody>;

pub(super) async fn run(listener: TcpListener, routing: Arc<PublicIngress>) -> Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            received = listener.accept() => {
                let (mut stream, peer) = received.context("接受 HTTP 业务连接")?;
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                let routing = routing.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    tunnel_transport::tune_tcp(&stream);
                    if let Err(error) = async {
                        let actual_local_port = stream.local_addr()?.port();
                        let (source, destination) = routing.trusted_proxies.connection_addresses(&mut stream, peer).await?;
                        let peer = IngressPeer { source, destination, actual_local_port, protocol: SecurityProtocol::Http };
                        serve(stream, peer, routing, None).await
                    }.await {
                        tracing::debug!(%error, "HTTP 业务连接已结束");
                    }
                });
            }
            Some(result) = tasks.join_next() => if let Err(error) = result {
                tracing::error!(%error, "HTTP 业务任务异常退出");
            },
        }
    }
}

/// 已完成安全传输握手的请求复用公网路由和 HTTP 回源。
pub(super) async fn proxy_secure<B>(
    request: Request<B>,
    peer: IngressPeer,
    routing: &PublicIngress,
    tls_host: &str,
) -> ProxyResponse
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<ProxyError>,
{
    let Ok(host) = normalize_public_host(tls_host) else {
        return bad_request();
    };
    proxy(request, peer, routing, Some(&host), None).await
}

async fn proxy<B>(
    request: Request<B>,
    peer: IngressPeer,
    routing: &PublicIngress,
    tls_host: Option<&str>,
    switched: Option<&Mutex<Option<Switched>>>,
) -> ProxyResponse
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<ProxyError>,
{
    let version = request.version();
    let mut response = route_request(request, peer, routing, tls_host, switched).await;
    // 外部响应使用接入协议版本，与目标返回的 HTTP 版本独立。
    *response.version_mut() = version;
    if matches!(version, Version::HTTP_2 | Version::HTTP_3) {
        response.headers_mut().remove(CONNECTION);
    }
    // 只发布由当前网关监听的 HTTP/3 入口。
    response.headers_mut().remove(ALT_SVC);
    if tls_host.is_some()
        && version != Version::HTTP_3
        && let Some(endpoint) = routing.endpoints.https_http3
        && let Ok(value) = HeaderValue::from_str(&format!("h3=\":{}\"; ma=300", endpoint.port()))
    {
        response.headers_mut().insert(ALT_SVC, value);
    }
    response
}

async fn route_request<B>(
    mut request: Request<B>,
    peer: IngressPeer,
    routing: &PublicIngress,
    tls_host: Option<&str>,
    switched: Option<&Mutex<Option<Switched>>>,
) -> ProxyResponse
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<ProxyError>,
{
    if request.method() == Method::CONNECT {
        return error_response(StatusCode::METHOD_NOT_ALLOWED);
    }
    let host = match headers::authority(&mut request, tls_host.is_some()) {
        Ok(host) => host,
        Err(_) => return bad_request(),
    };
    let path = match headers::canonical_path(request.uri().path()) {
        Ok(path) => path,
        Err(_) => return bad_request(),
    };
    if tls_host.is_some_and(|name| name != host) {
        return error_response(StatusCode::MISDIRECTED_REQUEST);
    }
    let client_ws = match headers::inspect_request(&request) {
        Ok(value) => value,
        Err(status) => return error_response(status),
    };
    let credentials = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| basic::credentials(value.as_bytes()));
    let route = routing
        .resolve_http(
            &host,
            &path,
            credentials.as_ref().map(|claim| claim.username.as_str()),
            peer,
        )
        .await;
    let route = match route {
        Ok(Some(route)) => route,
        Ok(None) => return error_response(StatusCode::NOT_FOUND),
        Err(error) => {
            tracing::debug!(%error, "HTTP 业务路由查询失败");
            return unavailable();
        }
    };
    if route.config.force_https && tls_host.is_none() {
        let Some(port) = routing.https_redirect_port() else {
            return unavailable();
        };
        return redirect_https(&host, port, request.uri(), &path);
    }
    match basic::check(&route, credentials).await {
        Ok(true) => {}
        Ok(false) => {
            let mut response = error_response(StatusCode::UNAUTHORIZED);
            response.headers_mut().insert(
                WWW_AUTHENTICATE,
                hyper::header::HeaderValue::from_static("Basic realm=\"Tunnel\""),
            );
            return response;
        }
        Err(error) => {
            tracing::debug!(%error, "HTTP 入口认证未完成");
            return unavailable();
        }
    }
    if routing.endpoints.health(&route).status == "unhealthy" {
        return unavailable();
    }
    let frontend_upgrade = match client_ws {
        Some(expected) if switched.is_some() => Some((upgrade::on(&mut request), expected)),
        Some(_) => return bad_request(),
        None => None,
    };
    if request.uri().authority().is_some()
        || request.uri().path() != "*" && request.uri().path() != path
    {
        let mut canonical = if request.uri().path() == "*" {
            String::from("*")
        } else {
            path
        };
        if let Some(query) = request.uri().query() {
            canonical.push('?');
            canonical.push_str(query);
        }
        let Ok(uri) = canonical.parse() else {
            return bad_request();
        };
        *request.uri_mut() = uri;
    }
    *request.version_mut() = Version::HTTP_11;
    let request_headers = request.headers_mut();
    if route.config.username.is_some() {
        request_headers.remove(AUTHORIZATION);
    }
    request_headers.remove(EXPECT);
    if let Err(error) = headers::prepare_request(
        request_headers,
        &route.config,
        frontend_upgrade.is_some(),
        peer.source.ip(),
        tls_host.is_some(),
    ) {
        tracing::debug!(%error, "HTTP 请求头无法转发");
        return unavailable();
    }
    let work = match routing.open_tcp(&route).await {
        Ok(work) => work,
        Err(error) => {
            tracing::debug!(%error, "HTTP 业务目标当前不可用");
            return error_response(StatusCode::BAD_GATEWAY);
        }
    };
    let proxied = forward(work, request, &route.config, frontend_upgrade, switched).await;
    proxied.unwrap_or_else(|error| {
        tracing::debug!(%error, "HTTP 业务转发未完成");
        error_response(StatusCode::BAD_GATEWAY)
    })
}

async fn forward<B>(
    mut work: PublicStream,
    mut request: Request<B>,
    config: &tunnel_storage::PublicRouteConfig,
    frontend_upgrade: Option<(OnUpgrade, String)>,
    switched: Option<&Mutex<Option<Switched>>>,
) -> Result<ProxyResponse>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<ProxyError>,
{
    let hook_headers = work.take_hook_headers();
    hook_headers.apply_request(request.headers_mut())?;
    let revoked = work.revocation();
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(MAX_BUFFER)
        .max_headers(MAX_HEADERS)
        .handshake(TokioIo::new(work))
        .await?;
    let driver = AbortDriver(tokio::spawn(async move {
        if let Err(error) = connection.with_upgrades().await {
            tracing::debug!(%error, "HTTP 目标连接已结束");
        }
    }));
    let mut response = sender
        .send_request(request.map(|body| ProxyStream::new(body, None)))
        .await?;
    let is_upgrade = response.status() == StatusCode::SWITCHING_PROTOCOLS;
    if is_upgrade {
        let (frontend, expected) = frontend_upgrade.context("请求未授权连接升级")?;
        ensure!(
            headers::is_websocket(response.headers())?,
            "目标返回未协商的升级协议"
        );
        let mut accept = response.headers().get_all("sec-websocket-accept").iter();
        ensure!(
            accept.next().is_some_and(|value| value == &expected) && accept.next().is_none(),
            "目标未确认 WebSocket 握手"
        );
        headers::prepare_response(response.headers_mut(), config, true)?;
        hook_headers.apply_response(response.headers_mut())?;
        let backend = upgrade::on(&mut response);
        *switched
            .context("当前协议未启用 WebSocket 升级")?
            .lock()
            .map_err(|_| anyhow::anyhow!("HTTP 升级状态无法使用"))? = Some(Switched {
            frontend,
            backend,
            _driver: driver,
            revoked,
        });
        return Ok(response.map(|_| empty()));
    }
    headers::prepare_response(response.headers_mut(), config, false)?;
    hook_headers.apply_response(response.headers_mut())?;
    // 只要响应仍在转发就保留驱动，客户端提前断开时取消对应目标连接
    Ok(response.map(|body| ProxyStream::new(body, Some(driver)).boxed_unsync()))
}

fn redirect_https(host: &str, port: u16, uri: &hyper::Uri, path: &str) -> ProxyResponse {
    let authority = if port == 443 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let mut location = format!("https://{authority}{path}");
    if let Some(query) = uri.query() {
        location.push('?');
        location.push_str(query);
    }
    let Ok(location) = hyper::header::HeaderValue::from_str(&location) else {
        return bad_request();
    };
    let mut response = error_response(StatusCode::PERMANENT_REDIRECT);
    response.headers_mut().insert(LOCATION, location);
    response
}

fn empty() -> ProxyBody {
    Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn error_response(status: StatusCode) -> ProxyResponse {
    let mut response = Response::new(empty());
    *response.status_mut() = status;
    if status == StatusCode::BAD_REQUEST || status == StatusCode::EXPECTATION_FAILED {
        response
            .headers_mut()
            .insert(CONNECTION, hyper::header::HeaderValue::from_static("close"));
    }
    response
}

fn bad_request() -> ProxyResponse {
    error_response(StatusCode::BAD_REQUEST)
}

fn unavailable() -> ProxyResponse {
    error_response(StatusCode::SERVICE_UNAVAILABLE)
}

struct Switched {
    frontend: OnUpgrade,
    backend: OnUpgrade,
    _driver: AbortDriver,
    revoked: watch::Receiver<()>,
}

impl Switched {
    async fn bridge(self) -> Result<()> {
        let Self {
            frontend,
            backend,
            _driver,
            mut revoked,
        } = self;
        tokio::select! {
            biased;
            _ = revoked.changed() => Ok(()),
            result = async {
                let (client, target) = timeout(HEAD_TIMEOUT, async {
                    tokio::try_join!(frontend, backend)
                })
                .await??;
                copy_bidirectional(&mut TokioIo::new(client), &mut TokioIo::new(target)).await?;
                Ok(())
            } => result,
        }
    }
}

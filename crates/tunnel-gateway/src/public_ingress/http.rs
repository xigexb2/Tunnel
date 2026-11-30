//! HTTP 入口按请求解析映射，并通过独立工作连接流式转发

use super::{IngressPeer, PublicIngress, basic, work::PublicStream};
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode, Version,
    body::{Bytes, Incoming},
    header::{AUTHORIZATION, CONNECTION, EXPECT, LOCATION, WWW_AUTHENTICATE},
    service::service_fn,
    upgrade::{self, OnUpgrade},
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, copy_bidirectional},
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
use tunnel_storage::{SecurityProtocol, normalize_public_host};

mod body;
mod headers;
use body::{AbortDriver, ProxyStream};

const MAX_CONNECTIONS: usize = 512;
const MAX_BUFFER: usize = 32 * 1024;
const MAX_HEADERS: usize = 96;
const HEAD_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECTION_LIFETIME: Duration = Duration::from_secs(3600);

type ProxyBody = UnsyncBoxBody<Bytes, hyper::Error>;
type ProxyResponse = Response<ProxyBody>;

pub(super) async fn run(listener: TcpListener, routing: Arc<PublicIngress>) -> Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            received = listener.accept() => {
                let (stream, peer) = received.context("接受 HTTP 业务连接")?;
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                let routing = routing.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    tunnel_transport::tune_tcp(&stream);
                    let Ok(destination) = stream.local_addr() else { return };
                    let peer = IngressPeer { source: peer, destination, protocol: SecurityProtocol::Http };
                    if let Err(error) = serve(stream, peer, routing, None).await {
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

/// TLS 终止传入握手的 SNI，后续每个请求都必须使用同一规范域名
pub(super) async fn serve<I>(
    io: I,
    peer: IngressPeer,
    routing: Arc<PublicIngress>,
    tls_host: Option<&str>,
) -> Result<()>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tls_host = tls_host
        .map(normalize_public_host)
        .transpose()?
        .map(Arc::<str>::from);
    let switched = Arc::new(Mutex::new(None::<Switched>));
    let requests = service_fn(|request| {
        let routing = routing.clone();
        let switched = switched.clone();
        let tls_host = tls_host.clone();
        async move {
            Ok::<_, Infallible>(
                proxy(request, peer, &routing, tls_host.as_deref(), &switched).await,
            )
        }
    });
    timeout(CONNECTION_LIFETIME, async {
        hyper::server::conn::http1::Builder::new()
            .max_buf_size(MAX_BUFFER)
            .max_headers(MAX_HEADERS)
            .timer(TokioTimer::new())
            .header_read_timeout(HEAD_TIMEOUT)
            .serve_connection(TokioIo::new(io), requests)
            .with_upgrades()
            .await?;
        let upgrade = switched.lock().ok().and_then(|mut slot| slot.take());
        if let Some(upgrade) = upgrade {
            upgrade.bridge().await?;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("HTTP 连接到达最长寿命")?
}

async fn proxy(
    mut request: Request<Incoming>,
    peer: IngressPeer,
    routing: &PublicIngress,
    tls_host: Option<&str>,
    switched: &Mutex<Option<Switched>>,
) -> ProxyResponse {
    if request.method() == Method::CONNECT {
        return error_response(StatusCode::METHOD_NOT_ALLOWED);
    }
    let host = match headers::authority(&request) {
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
    let frontend_upgrade = client_ws.map(|expected| (upgrade::on(&mut request), expected));
    if request.uri().path() != "*" && request.uri().path() != path {
        let mut canonical = path;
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

async fn forward(
    work: PublicStream,
    request: Request<Incoming>,
    config: &tunnel_storage::PublicRouteConfig,
    frontend_upgrade: Option<(OnUpgrade, String)>,
    switched: &Mutex<Option<Switched>>,
) -> Result<ProxyResponse> {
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
        let backend = upgrade::on(&mut response);
        *switched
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

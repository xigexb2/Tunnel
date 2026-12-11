//! 在每个 HTTP 请求上选择 FRP 域名、路径和用户对应的代理。

mod h2;
use super::{BoxStream, Business, HEADER_TIMEOUT, Protocol, Route, credentials};
use anyhow::{Context, Result, ensure};
pub(super) use h2::serve as serve_h2;
use http_body_util::{BodyExt, Empty, combinators::UnsyncBoxBody};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Uri, Version,
    body::{Body, Bytes, Frame, Incoming, SizeHint},
    header::{self, HeaderName, HeaderValue},
    http::uri::Authority,
    service::service_fn,
    upgrade::{self, OnUpgrade},
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    convert::Infallible,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{io::copy_bidirectional, task::JoinHandle, time::timeout};
use tunnel_storage::normalize_public_host;

const MAX_HEADERS: usize = 96;
const MAX_BUFFER: usize = 64 * 1024;
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);

type ProxyResponse = Response<UnsyncBoxBody<Bytes, hyper::Error>>;
type UpgradeSlot = Mutex<Option<UpgradedConnection>>;

pub(super) async fn serve(
    socket: BoxStream,
    peer: SocketAddr,
    business: Arc<Business>,
) -> Result<()> {
    let slot = Arc::new(UpgradeSlot::default());
    let pending = slot.clone();
    hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_BUFFER)
        .serve_connection(
            TokioIo::new(socket),
            service_fn(move |request| {
                let pending = pending.clone();
                let business = business.clone();
                async move { Ok::<_, Infallible>(handle(request, &business, peer, &pending).await) }
            }),
        )
        .with_upgrades()
        .await?;
    let upgrade = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some(upgrade) = upgrade {
        upgrade.relay().await?;
    }
    Ok(())
}

async fn handle(
    request: Request<Incoming>,
    business: &Business,
    peer: SocketAddr,
    pending: &UpgradeSlot,
) -> ProxyResponse {
    if request.method() == Method::CONNECT
        && (request
            .body()
            .size_hint()
            .exact()
            .is_none_or(|len| len != 0)
            || request.headers().contains_key(header::TRANSFER_ENCODING))
    {
        return response(StatusCode::BAD_REQUEST);
    }
    let absolute = request.version() != Version::HTTP_2 && request.uri().authority().is_some();
    let host = request.uri().authority().cloned().or_else(|| {
        let name = request.headers().get(header::HOST)?.to_str().ok()?;
        Authority::try_from(name).ok()
    });
    let Some(host) = host else {
        return response(StatusCode::BAD_REQUEST);
    };
    let Ok(domain) = normalize_public_host(host.host()) else {
        return response(StatusCode::BAD_REQUEST);
    };
    let auth = if absolute {
        header::PROXY_AUTHORIZATION
    } else {
        header::AUTHORIZATION
    };
    let claims = request
        .headers()
        .get(&auth)
        .and_then(|value| credentials(value.as_bytes()));
    // 正向代理匹配兼容旧 Authorization 用法，密码仍由代理认证头验证。
    let fallback = (absolute && !request.headers().contains_key(&auth))
        .then(|| {
            request
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|value| credentials(value.as_bytes()))
        })
        .flatten();
    let user = claims
        .as_ref()
        .or(fallback.as_ref())
        .map_or("", |value| &value.user);
    let path = percent_encoding::percent_decode_str(request.uri().path()).decode_utf8_lossy();
    let Some(route) = business.resolve(Protocol::Http, &domain, &path, user) else {
        return response(StatusCode::NOT_FOUND);
    };
    if !route.check_auth(claims.as_ref()) {
        let (status, header) = if absolute {
            (
                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                header::PROXY_AUTHENTICATE,
            )
        } else {
            (StatusCode::UNAUTHORIZED, header::WWW_AUTHENTICATE)
        };
        let mut response = response(status);
        response.headers_mut().insert(
            header,
            HeaderValue::from_static("Basic realm=\"Restricted\""),
        );
        return response;
    }
    match forward(route, request, host, peer, pending).await {
        Ok(response) => response,
        Err(error) => {
            tracing::debug!(%error, "FRP HTTP 目标请求失败");
            let status = if error
                .downcast_ref::<tokio::time::error::Elapsed>()
                .is_some()
            {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            };
            response(status)
        }
    }
}

async fn forward(
    route: Arc<Route>,
    mut request: Request<Incoming>,
    authority: Authority,
    peer: SocketAddr,
    pending: &UpgradeSlot,
) -> Result<ProxyResponse> {
    let connect = request.method() == Method::CONNECT;
    let websocket = websocket(request.headers());
    let frontend = (connect || websocket).then(|| upgrade::on(&mut request));
    let host = route
        .rewrite_host
        .clone()
        .unwrap_or(HeaderValue::from_str(authority.as_str())?);
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", |path| path.as_str());
    // HTTP 正向代理形式沿用完整 URI，其余请求保留原始路径和查询串。
    if !connect && (request.version() == Version::HTTP_2 || request.uri().scheme().is_none()) {
        *request.uri_mut() = path.parse::<Uri>()?;
    }
    *request.version_mut() = Version::HTTP_11;
    let headers = request.headers_mut();
    strip_connection(headers, websocket);
    if !connect {
        headers.remove(header::PROXY_AUTHORIZATION);
    }
    headers.remove("forwarded");
    headers.insert(header::HOST, host);
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_str(&peer.ip().to_string())?,
    );
    headers.insert(
        "x-forwarded-host",
        HeaderValue::from_str(authority.as_str())?,
    );
    headers.insert("x-forwarded-proto", HeaderValue::from_static("http"));
    for (name, value) in &route.request_headers {
        headers.insert(name.clone(), value.clone());
    }
    let (stream, _) = route.open(Some(peer), None).await?;
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_BUFFER)
        .handshake(TokioIo::new(stream))
        .await?;
    let stopped = route.stopped.clone();
    let driver = Driver(tokio::spawn(async move {
        tokio::select! {
            _ = stopped.cancelled() => {},
            result = connection.with_upgrades() => if let Err(error) = result {
                tracing::debug!(%error, "FRP HTTP 目标连接结束");
            },
        }
    }));
    let mut response = timeout(RESPONSE_TIMEOUT, sender.send_request(request)).await??;
    let switching = response.status() == StatusCode::SWITCHING_PROTOCOLS;
    if switching {
        ensure!(
            self::websocket(response.headers()),
            "FRP HTTP 目标返回未协商的升级协议"
        );
    }
    strip_connection(response.headers_mut(), switching);
    for (name, value) in &route.response_headers {
        response.headers_mut().insert(name.clone(), value.clone());
    }
    if switching || (connect && response.status().is_success()) {
        let frontend = frontend.context("FRP HTTP 请求未授权升级")?;
        let target = upgrade::on(&mut response);
        *pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(UpgradedConnection {
            frontend,
            target,
            route,
            _driver: driver,
        });
        return Ok(response.map(|_| empty()));
    }
    Ok(response.map(|incoming| {
        ForwardBody {
            incoming,
            _driver: driver,
        }
        .boxed_unsync()
    }))
}

fn strip_connection(headers: &mut HeaderMap, keep_upgrade: bool) {
    let nominated = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect::<Vec<_>>();
    for name in nominated {
        if name != header::CONTENT_LENGTH {
            headers.remove(name);
        }
    }
    let remove = headers
        .keys()
        .filter(|name| connection_header(name))
        .cloned()
        .collect::<Vec<_>>();
    for name in remove {
        headers.remove(name);
    }
    if keep_upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
}

pub(super) fn connection_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "transfer-encoding"
            | "upgrade"
            | "proxy-connection"
            | "te"
            | "trailer"
    )
}

fn websocket(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|value| value.trim().eq_ignore_ascii_case("upgrade"))
}

struct Driver(JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct ForwardBody {
    incoming: Incoming,
    _driver: Driver,
}

impl Body for ForwardBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        Pin::new(&mut self.incoming).poll_frame(context)
    }

    fn size_hint(&self) -> SizeHint {
        self.incoming.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.incoming.is_end_stream()
    }
}

struct UpgradedConnection {
    frontend: OnUpgrade,
    target: OnUpgrade,
    route: Arc<Route>,
    _driver: Driver,
}

impl UpgradedConnection {
    async fn relay(self) -> Result<()> {
        tokio::select! {
            biased;
            _ = self.route.stopped.cancelled() => Ok(()),
            result = async {
                let (frontend, target) = timeout(HEADER_TIMEOUT, async { tokio::try_join!(self.frontend, self.target) }).await??;
                copy_bidirectional(&mut TokioIo::new(frontend), &mut TokioIo::new(target)).await?;
                Ok(())
            } => result,
        }
    }
}

fn empty() -> UnsyncBoxBody<Bytes, hyper::Error> {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

fn response(status: StatusCode) -> ProxyResponse {
    let mut response = Response::new(empty());
    *response.status_mut() = status;
    response
}

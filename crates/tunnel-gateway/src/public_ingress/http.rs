//! HTTP 入口按请求解析映射，并通过独立工作连接流式转发

use super::{IngressPeer, PublicIngress, basic};
use crate::server_hooks::AccessRejection;
use anyhow::{Context, Result};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode, Version,
    body::{Body, Bytes},
    header::{ALT_SVC, AUTHORIZATION, CONNECTION, EXPECT, HeaderValue, LOCATION, WWW_AUTHENTICATE},
    upgrade,
};
use std::{
    error::Error,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpListener, sync::Semaphore, task::JoinSet};
use tunnel_storage::{PublicKind, SecurityProtocol, normalize_public_host};
use tunnel_transport::accept_tcp;

mod body;
mod forward;
mod headers;
mod server;
mod websocket;
pub(super) use body::RouteAccess;
use forward::forward;
pub(super) use server::{Alpn, serve};
use websocket::Switched;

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
            received = accept_tcp(&listener) => {
                let (mut stream, peer) = received.context("接受 HTTP 业务连接")?;
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                let routing = routing.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    tunnel_transport::tune_tcp(&stream);
                    if let Err(error) = async {
                        let actual_local_port = stream.local_addr()?.port();
                        let (source, destination) = routing.trusted_proxies.connection_addresses(&mut stream, peer).await?;
                        let peer = IngressPeer { source, destination, actual_local_port, protocol: SecurityProtocol::Http, web: None };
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
    let advertised_port = response
        .extensions_mut()
        .remove::<WebHttp3>()
        .map(|port| port.0);
    if tls_host.is_some()
        && version != Version::HTTP_3
        && let Some(port) = advertised_port
        && let Ok(value) = HeaderValue::from_str(&format!("h3=\":{port}\"; ma=300"))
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
    let user = credentials.as_ref().map(|claim| claim.username.as_str());
    let socket_kind = if tls_host.is_some() {
        PublicKind::Wss
    } else {
        PublicKind::Ws
    };
    let socket_route = if peer.web.is_none() && client_ws.is_some() && switched.is_some() {
        routing
            .resolve_socket(socket_kind, &host, &path, user, peer)
            .await
    } else {
        Ok(None)
    };
    let route = match socket_route {
        Ok(None) => routing.resolve_http(&host, &path, user, peer).await,
        result => result,
    };
    let route = match route {
        Ok(Some(route)) => route,
        Ok(None) => return error_response(StatusCode::NOT_FOUND),
        Err(error) => {
            if error
                .downcast_ref::<AccessRejection>()
                .is_some_and(AccessRejection::denied)
            {
                return error_response(StatusCode::FORBIDDEN);
            }
            tracing::debug!(%error, "HTTP 业务路由查询失败");
            return unavailable();
        }
    };
    if route.config.force_https && tls_host.is_none() {
        let Some(port) = route.config.listen_port else {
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
    if route.config.kind.is_socket() {
        let (Some(expected), Some(switched)) = (client_ws, switched) else {
            return bad_request();
        };
        return websocket::accept(
            routing,
            &route,
            upgrade::on(&mut request),
            &expected,
            switched,
        )
        .await;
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
    let response_headers = match headers::prepare_request(
        request_headers,
        &route.config,
        frontend_upgrade.is_some(),
        peer.source,
        tls_host.is_some(),
    ) {
        Ok(headers) => headers,
        Err(error) => {
            tracing::debug!(%error, "HTTP 请求头无法转发");
            return bad_request();
        }
    };
    use tunnel_session::ActiveLinkKind;
    let kind = match (frontend_upgrade.is_some(), tls_host.is_some()) {
        (true, true) => ActiveLinkKind::PublicWss,
        (true, false) => ActiveLinkKind::PublicWs,
        (false, true) => ActiveLinkKind::PublicHttps,
        (false, false) => ActiveLinkKind::PublicHttp,
    };
    let work = match routing.open_tcp(&route, kind).await {
        Ok(work) => work,
        Err(error) => {
            if let Some(rejection) = error.downcast_ref::<AccessRejection>() {
                return error_response(if rejection.denied() {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                });
            }
            tracing::debug!(%error, "HTTP 业务目标当前不可用");
            return error_response(StatusCode::BAD_GATEWAY);
        }
    };
    let proxied = forward(
        work,
        request,
        &route.config,
        response_headers,
        frontend_upgrade,
        switched,
    )
    .await;
    let mut response = proxied.unwrap_or_else(|error| {
        tracing::debug!(%error, "HTTP 业务转发未完成");
        error_response(StatusCode::BAD_GATEWAY)
    });
    if route.config.web_http3 {
        response
            .extensions_mut()
            .insert(WebHttp3(peer.actual_local_port));
    }
    response
}

#[derive(Clone, Copy)]
struct WebHttp3(u16);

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

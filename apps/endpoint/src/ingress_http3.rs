//! HTTP/3 在端点校验路由和请求边界，按请求复用 HTTP/1 的安全和业务通道。

use anyhow::{Result, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use h3::{
    error::Code,
    server::{RequestResolver, RequestStream},
};
use hyper::{
    Method, Request, Response, StatusCode, Uri,
    header::{self, HeaderMap, HeaderValue},
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{sync::Semaphore, task::JoinSet, time::timeout};
use tunnel_protocol::http_headers::hooks::HEADER_PREFIX;

use super::{
    ingress_quic::{Ingress, MAX_STREAMS},
    ingress_stream::{Check, Payload, forward_http},
};
use crate::security;

#[path = "ingress_http3_response.rs"]
mod response;

type Incoming = RequestResolver<h3_quinn::Connection, Bytes>;
type Input = RequestStream<h3_quinn::RecvStream, Bytes>;
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_BODY: usize = 8 * 1024 * 1024;
// 长响应继续占用请求名额，收到上游响应头后立即交还请求体暂存名额。
static REQUESTS: Semaphore = Semaphore::const_new(512);
static BUFFERS: Semaphore = Semaphore::const_new(32);

pub(super) async fn serve(connection: quinn::Connection, ingress: Arc<Ingress>) -> Result<()> {
    let peer = connection.remote_address();
    let listen = ingress.route.listen;
    let local = SocketAddr::new(connection.local_ip().unwrap_or(listen.ip()), listen.port());
    let mut builder = h3::server::builder();
    // 部分客户端只在数据或头帧处理结束标志，避免在响应尾部追加可选的扩展帧。
    builder.send_grease(false).max_field_section_size(32 * 1024);
    let mut http = timeout(
        HEADER_TIMEOUT,
        builder.build(h3_quinn::Connection::new(connection.clone())),
    )
    .await??;
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = connection.closed() => break,
            Some(result) = requests.join_next() => if let Err(error) = result {
                tracing::warn!(%peer, %local, %error, "Endpoint HTTP/3 请求任务异常");
            },
            incoming = http.accept(), if requests.len() < usize::from(MAX_STREAMS) => {
                let Some(incoming) = incoming? else { break };
                ensure!(connection.remote_address() == peer, "HTTP/3 来源地址已改变");
                let Ok(permit) = REQUESTS.try_acquire() else {
                    connection.close(quinn::VarInt::from_u32(Code::H3_EXCESSIVE_LOAD.value() as u32), b"");
                    break;
                };
                let ingress = ingress.clone();
                requests.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = handle(incoming, peer, local, &ingress).await {
                        tracing::debug!(%peer, %local, %error, "Endpoint HTTP/3 请求失败");
                    }
                });
            }
        }
    }
    requests.shutdown().await;
    Ok(())
}

async fn handle(
    incoming: Incoming,
    peer: SocketAddr,
    local: SocketAddr,
    ingress: &Ingress,
) -> Result<()> {
    let (request, stream) = timeout(HEADER_TIMEOUT, incoming.resolve_request()).await??;
    let (mut reply, mut body) = stream.split();
    let response = match exchange(request, &mut body, peer, local, ingress).await {
        Ok(response) => response,
        Err(status) => {
            body.stop_sending(Code::H3_NO_ERROR);
            tracing::debug!(%peer, %local, %status, "Endpoint HTTP/3 请求处理失败");
            Response::builder()
                .status(status)
                .body(Payload::Data(Bytes::new()))?
        }
    };
    if let Err(error) = response::write(&mut reply, response).await {
        // 响应头可能已发出，绝不能再发送第二个 HTTP 状态行。
        reply.stop_stream(Code::H3_INTERNAL_ERROR);
        return Err(error);
    }
    Ok(())
}

async fn exchange(
    mut request: Request<()>,
    input: &mut Input,
    peer: SocketAddr,
    local: SocketAddr,
    ingress: &Ingress,
) -> Result<Response<Payload>, StatusCode> {
    let length = prepare(&mut request, peer, ingress)?;
    let engine = ingress.security.engine();
    let limit = engine.map_or(MAX_BODY, |e| e.limits().max_body_bytes.min(MAX_BODY));
    let deadline = engine.map_or(BODY_TIMEOUT, |e| e.limits().timeout().min(BODY_TIMEOUT));
    let slot = BUFFERS
        .try_acquire()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let body = timeout(deadline, collect(input, length, limit))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)??;
    request
        .headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
    let request = request.map(|()| body);
    let (request, check) = match engine {
        Some(engine) => {
            let (request, check) = Check::collected(engine, request, peer, local)?;
            (request, Some(check))
        }
        None => (request.map(Payload::Data), None),
    };
    let (reply, drivers) = forward_http(ingress.target(peer), request).await?;
    drop(slot);
    match check {
        Some(check) => check.response(reply, drivers).await,
        None => Ok(reply.map(|body| Payload::Streaming {
            body,
            _drivers: Some(drivers),
        })),
    }
}

fn prepare(
    request: &mut Request<()>,
    peer: SocketAddr,
    ingress: &Ingress,
) -> Result<Option<usize>, StatusCode> {
    let bad = StatusCode::BAD_REQUEST;
    if request.method() == Method::CONNECT {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let uri = request.uri();
    if uri.scheme_str() != Some("https") {
        return Err(bad);
    }
    // h3 解码器已经拒绝重复 Host 及 Host 与 :authority 不一致的请求。
    let authority = uri.authority().ok_or(bad)?.as_str();
    security::validate_host(authority, &ingress.route.host)
        .map_err(|_| StatusCode::MISDIRECTED_REQUEST)?;
    security::validate_route_path(uri.path(), &ingress.route.path)
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let host = HeaderValue::from_str(authority).map_err(|_| bad)?;
    let origin = Uri::from(uri.path_and_query().ok_or(bad)?.clone());
    let length = request_length(request.headers())?;
    *request.uri_mut() = origin;
    let headers = request.headers_mut();
    // 连接级字段和来源声明不能从外部请求带进业务服务。
    let untrusted = headers
        .keys()
        .filter(|name| {
            let name = name.as_str();
            matches!(
                name,
                "forwarded"
                    | "x-real-ip"
                    | "proxy-authorization"
                    | "proxy-authenticate"
                    | "te"
                    | "trailer"
            ) || name.starts_with("x-forwarded-")
                || name.starts_with(HEADER_PREFIX)
        })
        .cloned()
        .collect::<Vec<_>>();
    for name in untrusted {
        headers.remove(name);
    }
    headers.insert(header::HOST, host.clone());
    headers.insert("x-forwarded-host", host);
    headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_str(&peer.ip().to_string()).map_err(|_| bad)?,
    );
    headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    Ok(length)
}

fn request_length(headers: &HeaderMap) -> Result<Option<usize>, StatusCode> {
    let bad = StatusCode::BAD_REQUEST;
    if headers.len() > 128
        || headers.get_all(header::AUTHORIZATION).iter().count() > 1
        || [
            "connection",
            "upgrade",
            "transfer-encoding",
            "keep-alive",
            "proxy-connection",
        ]
        .iter()
        .any(|name| headers.contains_key(*name))
        || headers.get_all(header::TE).iter().any(|value| {
            !value
                .as_bytes()
                .trim_ascii()
                .eq_ignore_ascii_case(b"trailers")
        })
    {
        return Err(bad);
    }
    if headers.contains_key(header::EXPECT) {
        return Err(StatusCode::EXPECTATION_FAILED);
    }
    let mut fields = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(length) = fields.next() else {
        return Ok(None);
    };
    if fields.next().is_some() || !length.as_bytes().iter().all(u8::is_ascii_digit) {
        return Err(bad);
    }
    length
        .to_str()
        .ok()
        .and_then(|s| s.parse().ok())
        .map(Some)
        .ok_or(bad)
}

async fn collect(
    input: &mut Input,
    length: Option<usize>,
    limit: usize,
) -> Result<Bytes, StatusCode> {
    if length.is_some_and(|size| size > limit) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let bad = StatusCode::BAD_REQUEST;
    let mut body = BytesMut::new();
    while let Some(chunk) = input.recv_data().await.map_err(|_| bad)? {
        let total = body.len().saturating_add(chunk.remaining());
        if total > limit {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if length.is_some_and(|size| total > size) {
            return Err(bad);
        }
        body.put(chunk);
    }
    if length.is_some_and(|size| body.len() != size)
        || input.recv_trailers().await.map_err(|_| bad)?.is_some()
    {
        return Err(bad);
    }
    Ok(body.freeze())
}

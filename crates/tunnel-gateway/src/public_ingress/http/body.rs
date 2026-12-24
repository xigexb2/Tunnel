//! Pingora 流式读取源站响应，沿用下游背压和路由撤销语义。
use super::{ProxyBody, ProxyError, empty};
use crate::public_ingress::work::{PublicRevocation, PublicWorkTask};
use futures_util::stream;
use http_body_util::{BodyExt, StreamBody};
use hyper::{
    StatusCode,
    body::{Bytes, Frame},
};
use pingora_core::protocols::http::v1::client::HttpSession;
use std::{io, time::Duration};
use tokio::time::timeout;

pub(super) const BODY_IDLE_LIMIT: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct ResponseBodyLimitExceeded;

impl std::fmt::Display for ResponseBodyLimitExceeded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("WAF 响应体超过预算")
    }
}

impl std::error::Error for ResponseBodyLimitExceeded {}

#[derive(Clone)]
pub(in crate::public_ingress) struct RouteAccess(pub(super) PublicRevocation);

impl RouteAccess {
    pub(in crate::public_ingress) async fn revoked(mut self) {
        let _ = self.0.changed().await;
    }
}

pub(super) fn response_body(
    mut upstream: Box<HttpSession>,
    mut task: Option<PublicWorkTask>,
    revoked: PublicRevocation,
    idle: Duration,
) -> ProxyBody {
    if upstream.is_body_done() {
        if let Some(task) = task.take() {
            task.finish();
        }
        return empty();
    }
    // 每次下游拉取时才读下一块，不为慢速连接建立无界队列。
    let frames = stream::try_unfold(
        (upstream, task, revoked),
        move |(mut session, mut task, mut revoked)| async move {
            let data = tokio::select! {
                biased;
                _=revoked.changed()=>return Err::<_, ProxyError>(io::Error::new(io::ErrorKind::PermissionDenied,"路由授权已撤销").into()),
                result=timeout(idle,session.read_body_bytes())=>result.map_err(|_|io::Error::new(io::ErrorKind::TimedOut,"回源读取超时"))??,
            };
            if (data.is_none() || session.is_body_done())
                && let Some(task) = task.take()
            {
                task.finish();
            }
            Ok(data.map(|bytes| (Frame::data(bytes), (session, task, revoked))))
        },
    );
    StreamBody::new(frames).boxed_unsync()
}

/// 在启用 WAF 响应阶段时有界收集回源响应，保证响应体不会绕过 SecLang。
/// 同时限制单块空闲时间和整个缓冲阶段的总时间，防止慢速源站长期占用任务。
pub(super) async fn collect_response_body(
    upstream: &mut HttpSession,
    revoked: &mut PublicRevocation,
    idle: Duration,
    total: Duration,
    max_bytes: usize,
) -> std::result::Result<Bytes, ProxyError> {
    let mut body = Vec::new();
    let deadline = tokio::time::Instant::now() + total;
    while !upstream.is_body_done() {
        let data = tokio::select! {
            biased;
            _ = revoked.changed() => {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "路由授权已撤销").into());
            }
            _ = tokio::time::sleep_until(deadline) => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "WAF 响应体读取总超时").into());
            }
            result = timeout(idle, upstream.read_body_bytes()) => {
                result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "回源读取超时"))??
            }
        };
        let Some(data) = data else { break };
        let next = body
            .len()
            .checked_add(data.len())
            .ok_or_else(|| Box::new(ResponseBodyLimitExceeded) as ProxyError)?;
        if next > max_bytes {
            return Err(Box::new(ResponseBodyLimitExceeded));
        }
        body.extend_from_slice(&data);
    }
    Ok(Bytes::from(body))
}

/// 将有界响应读取失败映射为可观测的 HTTP 状态，避免把超时误报为 413。
pub(super) fn response_body_error_status(error: &ProxyError) -> StatusCode {
    if error.downcast_ref::<ResponseBodyLimitExceeded>().is_some() {
        return StatusCode::PAYLOAD_TOO_LARGE;
    }
    let Some(error) = error.downcast_ref::<io::Error>() else {
        return StatusCode::BAD_GATEWAY;
    };
    match error.kind() {
        io::ErrorKind::TimedOut => StatusCode::GATEWAY_TIMEOUT,
        io::ErrorKind::PermissionDenied => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_GATEWAY,
    }
}

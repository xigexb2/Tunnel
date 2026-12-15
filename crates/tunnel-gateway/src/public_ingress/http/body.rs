//! Pingora 流式读取源站响应，沿用下游背压和路由撤销语义。
use super::{ProxyBody, ProxyError, empty};
use crate::public_ingress::work::{PublicRevocation, PublicWorkTask};
use futures_util::stream;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use pingora_core::protocols::http::v1::client::HttpSession;
use std::{io, time::Duration};
use tokio::time::timeout;

pub(super) const BODY_IDLE_LIMIT: Duration = Duration::from_secs(60);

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

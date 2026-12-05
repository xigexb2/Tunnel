//! 流式传递数据帧，并在响应取消时关闭配套的工作连接驱动

use super::{ProxyBody, ProxyError};
use crate::{
    public_ingress::work::{PublicRevocation, PublicWorkTask},
    relay::Activity,
};
use http_body_util::BodyExt;
use hyper::body::{Body, Bytes, Frame, SizeHint};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    task::JoinHandle,
    time::{Instant, Sleep, sleep_until},
};

pub(super) const BODY_IDLE_LIMIT: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub(in crate::public_ingress) struct RouteAccess(pub(super) PublicRevocation);

impl RouteAccess {
    pub(in crate::public_ingress) async fn revoked(mut self) {
        let _ = self.0.changed().await;
    }
}

pub(super) struct AbortDriver(pub(super) JoinHandle<()>, pub(super) Option<PublicWorkTask>);

impl AbortDriver {
    fn complete_response(&mut self) {
        if let Some(task) = self.1.take() {
            task.finish();
        }
    }
}

impl Drop for AbortDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) struct ProxyStream {
    body: ProxyBody,
    driver: Option<AbortDriver>,
    revoked: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    idle: Option<Pin<Box<Sleep>>>,
    upload: Option<Arc<Activity>>,
    finished: bool,
}

impl ProxyStream {
    pub(super) fn new<B>(body: B) -> Self
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<ProxyError>,
    {
        Self {
            body: body.map_err(Into::into).boxed_unsync(),
            driver: None,
            revoked: None,
            idle: None,
            upload: None,
            finished: false,
        }
    }

    pub(super) fn with_response(mut self, driver: AbortDriver, access: RouteAccess) -> Self {
        self.driver = Some(driver);
        self.revoked = Some(Box::pin(access.revoked()));
        if self.body.is_end_stream() {
            self.complete_response();
        }
        self
    }

    pub(super) fn with_upload(mut self, activity: Arc<Activity>) -> Self {
        self.upload = Some(activity);
        self
    }

    fn finish(&mut self) {
        self.finished = true;
        self.driver.take();
        self.revoked.take();
        self.idle.take();
        self.upload.take();
    }

    fn complete_response(&mut self) {
        if let Some(driver) = &mut self.driver {
            driver.complete_response();
        }
    }
}

impl Body for ProxyStream {
    type Data = Bytes;
    type Error = ProxyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.finished {
            return Poll::Ready(None);
        }
        if let Some(revoked) = &mut self.revoked
            && revoked.as_mut().poll(cx).is_ready()
        {
            self.finish();
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "HTTP 路由授权已撤销",
            )
            .into())));
        }
        loop {
            match Pin::new(&mut self.body).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    if let Some(activity) = &self.upload
                        && frame.data_ref().is_some_and(|bytes| !bytes.is_empty())
                    {
                        activity.mark();
                    }
                    if let Some(idle) = &mut self.idle {
                        idle.as_mut().reset(Instant::now() + BODY_IDLE_LIMIT);
                    }
                    if !frame.is_trailers() {
                        if self.body.is_end_stream() {
                            self.complete_response();
                        }
                        return Poll::Ready(Some(Ok(frame)));
                    }
                }
                Poll::Ready(terminal) => {
                    if terminal.is_none() {
                        self.complete_response();
                    }
                    self.finish();
                    return Poll::Ready(terminal);
                }
                Poll::Pending => {
                    let idle = self.idle.get_or_insert_with(|| {
                        Box::pin(sleep_until(Instant::now() + BODY_IDLE_LIMIT))
                    });
                    if idle.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    self.finish();
                    return Poll::Ready(Some(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP 业务请求或响应体空闲超时",
                    )
                    .into())));
                }
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        if self.finished {
            return SizeHint::with_exact(0);
        }
        self.body.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.finished || self.body.is_end_stream()
    }
}

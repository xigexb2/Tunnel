//! 流式传递数据帧，并在响应取消时关闭配套的工作连接驱动

use super::{ProxyBody, ProxyError};
use http_body_util::BodyExt;
use hyper::body::{Body, Bytes, Frame, SizeHint};
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::task::JoinHandle;

pub(super) struct AbortDriver(pub(super) JoinHandle<()>);

impl Drop for AbortDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) struct ProxyStream {
    body: ProxyBody,
    _driver: Option<AbortDriver>,
}

impl ProxyStream {
    pub(super) fn new<B>(body: B, driver: Option<AbortDriver>) -> Self
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<ProxyError>,
    {
        Self {
            body: body.map_err(Into::into).boxed_unsync(),
            _driver: driver,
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
        loop {
            let next = Pin::new(&mut self.body).poll_frame(cx);
            if !matches!(&next, Poll::Ready(Some(Ok(frame))) if frame.is_trailers()) {
                return next;
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
}

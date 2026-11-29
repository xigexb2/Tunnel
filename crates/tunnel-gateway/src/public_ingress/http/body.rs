//! 流式传递数据帧，并在响应取消时关闭配套的工作连接驱动

use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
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
    body: Incoming,
    _driver: Option<AbortDriver>,
}

impl ProxyStream {
    pub(super) fn new(body: Incoming, driver: Option<AbortDriver>) -> Self {
        Self {
            body,
            _driver: driver,
        }
    }
}

impl Body for ProxyStream {
    type Data = Bytes;
    type Error = hyper::Error;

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

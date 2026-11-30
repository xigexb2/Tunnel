//! 将 HTTP/3 请求体按 QUIC 流控递交给共享 HTTP 转发。

use h3::{error::Code, server::RequestStream};
use hyper::body::{Body, Buf, Bytes, Frame};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::time::{Instant, Sleep, sleep};

type Input = RequestStream<h3_quinn::RecvStream, Bytes>;

enum Phase {
    Data,
    Trailers,
    Finished,
}

pub(super) struct RequestBody {
    input: Input,
    idle: Pin<Box<Sleep>>,
    phase: Phase,
    remaining: Option<u64>,
}

impl RequestBody {
    pub(super) fn new(input: Input, length: Option<u64>) -> Self {
        Self {
            input,
            idle: Box::pin(sleep(super::IO_TIMEOUT)),
            phase: Phase::Data,
            remaining: length,
        }
    }

    fn frame(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        if matches!(self.phase, Phase::Data) {
            match ready!(self.input.poll_recv_data(cx)).map_err(io::Error::other)? {
                Some(mut data) => {
                    let length = data.remaining();
                    if let Some(remaining) = self.remaining.as_mut() {
                        *remaining = remaining
                            .checked_sub(length as u64)
                            .ok_or_else(length_error)?;
                    }
                    return Poll::Ready(Some(Ok(Frame::data(data.copy_to_bytes(length)))));
                }
                None => {
                    if self.remaining.is_some_and(|remaining| remaining > 0) {
                        return Poll::Ready(Some(Err(length_error())));
                    }
                    self.phase = Phase::Trailers;
                }
            }
        }
        if matches!(self.phase, Phase::Trailers) {
            let trailers = ready!(self.input.poll_recv_trailers(cx)).map_err(io::Error::other)?;
            self.phase = Phase::Finished;
            return Poll::Ready(trailers.map(|trailers| Ok(Frame::trailers(trailers))));
        }
        Poll::Ready(None)
    }
}

impl Body for RequestBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.frame(cx) {
            Poll::Pending if self.idle.as_mut().poll(cx).is_ready() => {
                self.input.stop_sending(Code::H3_REQUEST_CANCELLED);
                self.phase = Phase::Finished;
                Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HTTP/3 请求体空闲超时",
                ))))
            }
            Poll::Ready(Some(Ok(frame))) => {
                self.idle.as_mut().reset(Instant::now() + super::IO_TIMEOUT);
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => {
                self.input.stop_sending(Code::H3_MESSAGE_ERROR);
                self.phase = Phase::Finished;
                Poll::Ready(Some(Err(error)))
            }
            result => result,
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self.phase, Phase::Finished)
    }
}

impl Drop for RequestBody {
    fn drop(&mut self) {
        if !matches!(self.phase, Phase::Finished) {
            self.input.stop_sending(Code::H3_REQUEST_CANCELLED);
        }
    }
}

fn length_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "HTTP/3 请求体长度与声明值不一致",
    )
}

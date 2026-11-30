//! 原生 TLS 长度帧与现有 WebSocket 共用控制消息及数据帧边界

use super::{Io, WsByteStream, relay_transport::compression};
use anyhow::{Result as AnyResult, ensure};
use futures_util::{Sink, SinkExt, Stream};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    task::{Context, Poll},
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Bytes, Error, Message, protocol::CloseFrame},
};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tunnel_protocol::MAX_FRAME;

type Native = Framed<Box<dyn Io>, LengthDelimitedCodec>;

enum Carrier {
    WebSocket(Box<WebSocketStream<Box<dyn Io>>>),
    Native(Native),
}

struct WorkCounter(Arc<AtomicUsize>);

impl Drop for WorkCounter {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

pub struct Socket(Carrier, bool, Option<WorkCounter>);

impl Socket {
    pub fn websocket(stream: WebSocketStream<Box<dyn Io>>) -> Self {
        Self(Carrier::WebSocket(Box::new(stream)), false, None)
    }

    /// 长度前缀为四字节大端无符号整数，不计入载荷长度
    pub fn native(stream: Box<dyn Io>) -> Self {
        Self(
            Carrier::Native(
                LengthDelimitedCodec::builder()
                    .max_frame_length(MAX_FRAME)
                    .new_framed(stream),
            ),
            false,
            None,
        )
    }

    /// 计数保持到票据对应套接字的最后一个收发方向释放。
    pub fn with_work_counter(mut self, counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Relaxed);
        self.2 = Some(WorkCounter(counter));
        self
    }

    pub fn with_relay_compression(mut self, enabled: bool) -> Self {
        self.1 = enabled;
        self
    }

    pub fn relay_compression(&self) -> bool {
        self.1
    }

    /// 将已经认证的承载切换为复用字节流。
    pub fn into_relay_carrier(self) -> AnyResult<Box<dyn Io>> {
        match self.0 {
            Carrier::WebSocket(stream) => Ok(Box::new(WsByteStream::new(*stream))),
            Carrier::Native(stream) => {
                let parts = stream.into_parts();
                ensure!(
                    parts.read_buf.is_empty() && parts.write_buf.is_empty(),
                    "工作中继不允许在功能确认前开始复用"
                );
                Ok(parts.io)
            }
        }
    }

    pub async fn close(&mut self, frame: Option<CloseFrame>) -> Result<(), Error> {
        match &mut self.0 {
            Carrier::WebSocket(stream) => WebSocketStream::close(stream.as_mut(), frame).await,
            Carrier::Native(_) => SinkExt::close(self).await,
        }
    }
}

impl Stream for Socket {
    type Item = Result<Message, Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let message = match &mut this.0 {
            Carrier::WebSocket(stream) => Pin::new(stream).poll_next(cx),
            Carrier::Native(stream) => Pin::new(stream).poll_next(cx).map(|result| {
                result.map(|result| {
                    result
                        .map(|chunk| Message::Binary(chunk.freeze()))
                        .map_err(Error::Io)
                })
            }),
        };
        message.map(|message| {
            message.map(|result| match result? {
                Message::Binary(payload) => {
                    Ok(Message::Binary(compression::decode(payload, this.1)?))
                }
                message => Ok(message),
            })
        })
    }
}

impl Sink<Message> for Socket {
    type Error = Error;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        match &mut self.get_mut().0 {
            Carrier::WebSocket(stream) => Pin::new(stream).poll_ready(cx),
            Carrier::Native(stream) => {
                <Native as Sink<Bytes>>::poll_ready(Pin::new(stream), cx).map_err(Error::Io)
            }
        }
    }

    fn start_send(self: Pin<&mut Self>, message: Message) -> Result<(), Error> {
        let this = self.get_mut();
        let message = match message {
            Message::Binary(payload) if this.1 => Message::Binary(compression::encode(payload)),
            message => message,
        };
        match &mut this.0 {
            Carrier::WebSocket(stream) => Pin::new(stream).start_send(message),
            Carrier::Native(stream) => match message {
                Message::Binary(payload) => Pin::new(stream).start_send(payload).map_err(Error::Io),
                _ => Err(
                    io::Error::new(io::ErrorKind::InvalidInput, "原生中继只接受二进制帧").into(),
                ),
            },
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        match &mut self.get_mut().0 {
            Carrier::WebSocket(stream) => Pin::new(stream).poll_flush(cx),
            Carrier::Native(stream) => {
                <Native as Sink<Bytes>>::poll_flush(Pin::new(stream), cx).map_err(Error::Io)
            }
        }
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        match &mut self.get_mut().0 {
            Carrier::WebSocket(stream) => Pin::new(stream).poll_close(cx),
            Carrier::Native(stream) => {
                <Native as Sink<Bytes>>::poll_close(Pin::new(stream), cx).map_err(Error::Io)
            }
        }
    }
}

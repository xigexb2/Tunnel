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
    time::Duration,
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Bytes, Error, Message, protocol::CloseFrame},
};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tunnel_protocol::MAX_FRAME;
use tunnel_protocol::binary::envelope::Protocol;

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

/// 承载控制序号和数据帧状态的独占收发端
pub struct Socket {
    carrier: Carrier,
    pub(super) protocol: Option<Protocol>,
    pub(super) sent: u16,
    pub(super) received: u16,
    relay_compression: bool,
    work_counter: Option<WorkCounter>,
    control_heartbeat_secs: Option<u16>,
    device_resources: bool,
    p2p_traffic_checkpoint: bool,
    pub(super) half_close_idle: Option<Duration>,
}

impl Socket {
    /// 接管已经完成升级的 WebSocket，由调用方选择隧道协议
    pub fn websocket(stream: WebSocketStream<Box<dyn Io>>) -> Self {
        Self::new(Carrier::WebSocket(Box::new(stream)))
    }

    /// 长度前缀为四字节大端无符号整数，不计入载荷长度
    pub fn native(stream: Box<dyn Io>) -> Self {
        Self::new(Carrier::Native(
            LengthDelimitedCodec::builder()
                .max_frame_length(MAX_FRAME)
                .new_framed(stream),
        ))
    }

    fn new(carrier: Carrier) -> Self {
        Self {
            carrier,
            protocol: None,
            sent: 0,
            received: 0,
            relay_compression: false,
            work_counter: None,
            control_heartbeat_secs: None,
            device_resources: false,
            p2p_traffic_checkpoint: false,
            half_close_idle: None,
        }
    }

    /// 按入口绑定控制帧协议，调用方须在首次控制消息收发前完成绑定
    pub fn with_protocol(mut self, protocol: Protocol) -> Self {
        self.protocol = Some(protocol);
        self
    }

    /// 为无法感知对端退出的承载设置本地读到 EOF 后的空闲期限。
    pub(super) fn with_half_close_idle(mut self, idle: Duration) -> Self {
        self.half_close_idle = Some(idle);
        self
    }

    pub(crate) fn with_control_heartbeat(mut self, interval_secs: Option<u16>) -> Self {
        self.control_heartbeat_secs = interval_secs;
        self
    }

    /// 网关认证握手确认的主动心跳间隔，单位为秒，未协商时返回 `None`
    pub fn control_heartbeat_secs(&self) -> Option<u16> {
        self.control_heartbeat_secs
    }

    /// 仅记录当前已认证控制连接上的协商结果，重连后重新协商。
    pub fn with_device_resources(mut self, enabled: bool) -> Self {
        self.device_resources = enabled;
        self
    }

    /// 网关是否明确支持设备资源上报。
    pub fn device_resources(&self) -> bool {
        self.device_resources
    }

    pub(crate) fn with_p2p_traffic_checkpoint(mut self, enabled: bool) -> Self {
        self.p2p_traffic_checkpoint = enabled;
        self
    }

    /// 网关已确认访问端可以补报直连中途样本。
    pub fn p2p_traffic_checkpoint(&self) -> bool {
        self.p2p_traffic_checkpoint
    }

    /// 计数保持到票据对应套接字的最后一个收发方向释放。
    pub fn with_work_counter(mut self, counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Relaxed);
        self.work_counter = Some(WorkCounter(counter));
        self
    }

    /// 配置已经协商的中继压缩状态，须在工作数据收发前设置
    pub fn with_relay_compression(mut self, enabled: bool) -> Self {
        self.relay_compression = enabled;
        self
    }

    pub fn relay_compression(&self) -> bool {
        self.relay_compression
    }

    /// 将已认证承载移交给复用驱动，原生承载还有未处理数据时拒绝切换
    pub fn into_relay_carrier(self) -> AnyResult<Box<dyn Io>> {
        match self.carrier {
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
        match &mut self.carrier {
            Carrier::WebSocket(stream) => WebSocketStream::close(stream.as_mut(), frame).await,
            Carrier::Native(_) => SinkExt::close(self).await,
        }
    }
}

impl Stream for Socket {
    type Item = Result<Message, Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let message = match &mut this.carrier {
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
                Message::Binary(payload) => Ok(Message::Binary(compression::decode(
                    payload,
                    this.relay_compression,
                )?)),
                message => Ok(message),
            })
        })
    }
}

impl Sink<Message> for Socket {
    type Error = Error;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        match &mut self.get_mut().carrier {
            Carrier::WebSocket(stream) => Pin::new(stream).poll_ready(cx),
            Carrier::Native(stream) => {
                <Native as Sink<Bytes>>::poll_ready(Pin::new(stream), cx).map_err(Error::Io)
            }
        }
    }

    fn start_send(self: Pin<&mut Self>, message: Message) -> Result<(), Error> {
        let this = self.get_mut();
        let message = match message {
            Message::Binary(payload) if this.relay_compression => {
                Message::Binary(compression::encode(payload))
            }
            message => message,
        };
        match &mut this.carrier {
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
        match &mut self.get_mut().carrier {
            Carrier::WebSocket(stream) => Pin::new(stream).poll_flush(cx),
            Carrier::Native(stream) => {
                <Native as Sink<Bytes>>::poll_flush(Pin::new(stream), cx).map_err(Error::Io)
            }
        }
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        match &mut self.get_mut().carrier {
            Carrier::WebSocket(stream) => Pin::new(stream).poll_close(cx),
            Carrier::Native(stream) => {
                <Native as Sink<Bytes>>::poll_close(Pin::new(stream), cx).map_err(Error::Io)
            }
        }
    }
}

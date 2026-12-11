//! 登录成功后的 FRP 控制消息读写

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::BytesMut;
use tokio::io::{self as tokio_io, AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};

use crate::aead::AeadStream;
use crate::hello::Negotiation;
use crate::{Error, LegacyCfbStream, Message, WireProtocol, framing, legacy_cfb};

/// 控制连接本端角色，决定 v2 的读写密钥方向
#[derive(Clone, Copy, Debug)]
pub enum ControlRole {
    Client,
    Server,
}

/// 已登录的 FRP 控制连接
pub struct ControlConnection<S> {
    stream: ControlStream<S>,
    protocol: WireProtocol,
}

/// 维护控制方向的解密流与部分消息帧
pub struct ControlReader<S> {
    stream: ReadHalf<ControlStream<S>>,
    input: BytesMut,
    protocol: WireProtocol,
}

/// 维护控制方向的加密流
pub struct ControlWriter<S> {
    stream: WriteHalf<ControlStream<S>>,
    protocol: WireProtocol,
    writing: bool,
}

/// 底层流按协商版本应用持续的加密状态
enum ControlStream<S> {
    V1(LegacyCfbStream<S>),
    V2(Box<AeadStream<S>>),
}

impl<S> ControlConnection<S> {
    /// 选择与已完成握手版本对应的加密流
    pub(crate) fn new(
        stream: S,
        protocol: WireProtocol,
        negotiation: Option<Negotiation>,
        key: &[u8],
        role: ControlRole,
    ) -> Result<Self, Error> {
        let stream = match protocol {
            WireProtocol::V1 => ControlStream::V1(legacy_cfb(stream, key)?),
            WireProtocol::V2 => ControlStream::V2(Box::new(AeadStream::new(
                stream,
                negotiation.ok_or(Error::MissingCryptoNegotiation)?,
                key,
                role,
            )?)),
        };
        Ok(Self { stream, protocol })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> ControlConnection<S> {
    /// 将控制连接拆成两个可独立调度的方向
    pub fn into_split(self) -> (ControlReader<S>, ControlWriter<S>) {
        let (read, write) = tokio_io::split(self.stream);
        (
            ControlReader {
                stream: read,
                input: BytesMut::new(),
                protocol: self.protocol,
            },
            ControlWriter {
                stream: write,
                protocol: self.protocol,
                writing: false,
            },
        )
    }
}

impl<S: AsyncRead + Unpin> ControlReader<S> {
    /// 读取一条加密控制消息，取消后保留已经读入的字节
    pub async fn read_message(&mut self) -> Result<Message, Error> {
        framing::read_message(&mut self.stream, &mut self.input, self.protocol).await
    }
}

impl<S: AsyncWrite + Unpin> ControlWriter<S> {
    /// 写入并刷新加密控制消息
    ///
    /// 取消或发送失败时丢弃连接，防止部分消息被下一条消息续写
    pub async fn write_message(&mut self, message: &Message) -> Result<(), Error> {
        if self.writing {
            return Err(Error::Closed);
        }
        self.writing = true;
        framing::write_message(&mut self.stream, self.protocol, message).await?;
        self.writing = false;
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ControlStream<S> {
    /// 从协商后的加密流读取明文
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::V1(stream) => Pin::new(stream).poll_read(cx, out),
            Self::V2(stream) => Pin::new(stream.as_mut()).poll_read(cx, out),
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ControlStream<S> {
    /// 将明文提交给协商后的加密流
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::V1(stream) => Pin::new(stream).poll_write(cx, input),
            Self::V2(stream) => Pin::new(stream.as_mut()).poll_write(cx, input),
        }
    }

    /// 刷新加密流已接受的记录
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::V1(stream) => Pin::new(stream).poll_flush(cx),
            Self::V2(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    /// 结束底层流发送
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::V1(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::V2(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

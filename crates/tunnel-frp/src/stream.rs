//! 加密记录使用的有界缓冲读写

use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 加密方向在等待传输时保留的部分记录
#[derive(Default)]
pub(crate) struct WriteBuffer {
    bytes: Vec<u8>,
    sent: usize,
    failed: bool,
}

impl WriteBuffer {
    /// 写完上一条记录后接受下一批明文
    pub(crate) fn poll_accept(
        &mut self,
        stream: &mut (impl AsyncWrite + Unpin),
        cx: &mut Context<'_>,
        amount: usize,
        encode: impl FnOnce(&mut Vec<u8>) -> io::Result<()>,
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_drain(stream, cx))?;
        if amount == 0 {
            return Poll::Ready(Ok(0));
        }
        if let Err(error) = encode(&mut self.bytes) {
            self.failed = true;
            return Poll::Ready(Err(error));
        }
        // 一旦明文已加密便确认该写入，待发送的密文由缓冲持有
        if let Poll::Ready(Err(error)) = self.poll_drain(stream, cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(amount))
    }

    /// 将完整或部分加密记录送入底层流
    pub(crate) fn poll_drain(
        &mut self,
        stream: &mut (impl AsyncWrite + Unpin),
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.failed {
            return Poll::Ready(Err(io::Error::from(ErrorKind::BrokenPipe)));
        }
        while self.sent < self.bytes.len() {
            match ready!(Pin::new(&mut *stream).poll_write(cx, &self.bytes[self.sent..])) {
                Ok(0) => {
                    self.failed = true;
                    return Poll::Ready(Err(io::Error::from(ErrorKind::WriteZero)));
                }
                Ok(amount) => self.sent += amount,
                Err(error) => {
                    self.failed = true;
                    return Poll::Ready(Err(error));
                }
            }
        }
        self.sent = 0;
        self.bytes.clear();
        Poll::Ready(Ok(()))
    }
}

/// 读取指定长度的记录片段，遇到片段边界上的 EOF 时返回 false
pub(crate) fn poll_fill(
    stream: &mut (impl AsyncRead + Unpin),
    cx: &mut Context<'_>,
    buffer: &mut Vec<u8>,
    length: usize,
) -> Poll<io::Result<bool>> {
    let mut bytes = [0; 8192];
    while buffer.len() < length {
        let remaining = bytes.len().min(length - buffer.len());
        let mut out = ReadBuf::new(&mut bytes[..remaining]);
        ready!(Pin::new(&mut *stream).poll_read(cx, &mut out))?;
        if out.filled().is_empty() {
            return if buffer.is_empty() {
                Poll::Ready(Ok(false))
            } else {
                Poll::Ready(Err(io::Error::from(ErrorKind::UnexpectedEof)))
            };
        }
        buffer.extend_from_slice(out.filled());
    }
    Poll::Ready(Ok(true))
}

/// 将加密库失败转换为 I/O 错误
pub(crate) fn crypto_error() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "FRP cryptographic operation failed")
}

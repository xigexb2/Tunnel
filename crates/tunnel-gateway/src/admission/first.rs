//! 目标先发时允许问候语通过，仍从外部连接接入时起限制首字节等待时间。
//!
//! 创建时间：2026-12-30T13:03:00+08:00
//! 版本：0.0.9
//! 作者：xigexb

use anyhow::{Result, ensure};
use std::{
    future::Future,
    io::{self, Cursor},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    net::TcpStream,
    time::{Instant, Sleep, sleep_until, timeout_at},
};

/// 建立后端连接期间也执行截止时间。窥视首字节不消费数据，不影响随后的转发。
pub(crate) async fn during_setup<T>(
    socket: &TcpStream,
    deadline: Option<Instant>,
    setup: impl Future<Output = Result<T>>,
) -> Result<T> {
    let Some(deadline) = deadline else {
        return setup.await;
    };
    tokio::pin!(setup);
    let mut byte = [0];
    tokio::select! {
        read = timeout_at(deadline, socket.peek(&mut byte)) => {
            ensure!(read?? > 0, "访问方未发送首字节");
            setup.await
        }
        result = &mut setup => result,
    }
}

/// 直连和设备中继共用预读回放，所有字节都经过原有限速、计量和配额检查。
pub(crate) fn replay(
    socket: &mut TcpStream,
    prefix: Vec<u8>,
    deadline: Option<Instant>,
) -> (impl AsyncRead + Unpin + '_, impl AsyncWrite + Unpin + '_) {
    let (reader, writer) = socket.split();
    let reader = FirstByte {
        inner: reader,
        timer: deadline.map(|end| Box::pin(sleep_until(end))),
    };
    (Cursor::new(prefix).chain(reader), writer)
}

struct FirstByte<R> {
    inner: R,
    timer: Option<Pin<Box<Sleep>>>,
}

impl<R: AsyncRead + Unpin> AsyncRead for FirstByte<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        let Some(timer) = self.timer.as_mut() else {
            return result;
        };
        match result {
            Poll::Ready(Ok(())) if buf.filled().len() > before => self.timer = None,
            Poll::Ready(Ok(())) if buf.remaining() != 0 => {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            Poll::Pending if timer.as_mut().poll(cx).is_ready() => {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            _ => {}
        }
        result
    }
}

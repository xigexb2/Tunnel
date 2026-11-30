//! 在已认证的工作中继承载上复用独立工作流。

use crate::{Io, Socket};
use anyhow::{Context, Result, bail};
use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::Arc,
    task::{Context as PollContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Mutex, Semaphore, mpsc, oneshot},
    time::timeout,
};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config, Connection, Mode, Stream};

pub(super) const MAX_STREAMS: u8 = 32;
const MAX_CARRIERS: usize = 8;
const CLOSE_TIMEOUT: Duration = Duration::from_secs(3);
type Carrier = Connection<Compat<Box<dyn Io>>>;
type Open = oneshot::Sender<yamux::Result<Stream>>;

fn carrier(io: Box<dyn Io>, mode: Mode, max_streams: usize) -> Carrier {
    let mut config = Config::default();
    config
        .set_max_num_streams(max_streams)
        .set_max_connection_receive_window(Some(max_streams * 256 * 1024));
    Connection::new(io.compat(), config, mode)
}

pub(super) struct MultiplexClient {
    peer: Mutex<Option<Peer>>,
    carriers: Arc<Semaphore>,
    max_streams: usize,
}

struct Peer {
    requests: mpsc::Sender<Open>,
    remaining: usize,
}

impl MultiplexClient {
    pub(super) fn new(max_streams: u8) -> Self {
        Self {
            peer: Mutex::new(None),
            carriers: Arc::new(Semaphore::new(MAX_CARRIERS)),
            max_streams: usize::from(max_streams),
        }
    }

    pub(super) async fn open(
        &self,
        dial: impl Future<Output = Result<Socket>> + Send,
        compress: bool,
    ) -> Result<Socket> {
        let requests = {
            let mut current = self.peer.lock().await;
            if let Some(peer) = current.as_mut()
                && peer.remaining > 0
                && !peer.requests.is_closed()
            {
                peer.remaining -= 1;
                peer.requests.clone()
            } else {
                // 使用次数到达上限后新开承载。旧子流保留其承载，继续自然排空。
                *current = None;
                let permit = self
                    .carriers
                    .clone()
                    .try_acquire_owned()
                    .context("工作中继复用承载已满")?;
                let connection = carrier(
                    dial.await?.into_relay_carrier()?,
                    Mode::Client,
                    self.max_streams,
                );
                let (requests, pending) = mpsc::channel(self.max_streams);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(error) = run_client(connection, pending).await {
                        tracing::debug!(%error, "复用工作中继承载已结束");
                    }
                });
                *current = Some(Peer {
                    requests: requests.clone(),
                    remaining: self.max_streams - 1,
                });
                requests
            }
        };
        let (send, receive) = oneshot::channel();
        requests
            .try_send(send)
            .map_err(|_| anyhow::anyhow!("工作中继复用队列不可用"))?;
        let stream = receive.await.context("工作中继复用连接已结束")??;
        Ok(Socket::native(Box::new(ClientStream {
            stream: stream.compat(),
            _carrier: requests,
        }))
        .with_relay_compression(compress))
    }
}

struct ClientStream {
    stream: Compat<Stream>,
    _carrier: mpsc::Sender<Open>,
}

impl AsyncRead for ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut PollContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

enum DriverExit {
    Drain,
    Disconnected,
}

async fn run_client(mut connection: Carrier, mut requests: mpsc::Receiver<Open>) -> Result<()> {
    let mut opening: Option<Open> = None;
    let exit = poll_fn(|cx| {
        if opening.is_none() {
            match requests.poll_recv(cx) {
                Poll::Ready(Some(request)) => opening = Some(request),
                Poll::Ready(None) => return Poll::Ready(Ok(DriverExit::Drain)),
                Poll::Pending => {}
            }
        }
        if let Some(sender) = opening.take() {
            if sender.is_closed() {
                cx.waker().wake_by_ref();
            } else {
                match connection.poll_new_outbound(cx) {
                    Poll::Ready(result) => {
                        let _ = sender.send(result);
                        cx.waker().wake_by_ref();
                    }
                    Poll::Pending => opening = Some(sender),
                }
            }
        }
        connection.poll_next_inbound(cx).map(|result| match result {
            None => Ok(DriverExit::Disconnected),
            Some(Err(error)) => Err(error.into()),
            Some(Ok(_)) => bail!("网关不能在工作中继上主动打开流"),
        })
    })
    .await?;
    if matches!(exit, DriverExit::Drain) {
        // 最后一个子流释放时仍需发送已经交给复用器的结尾数据。
        timeout(CLOSE_TIMEOUT, poll_fn(|cx| connection.poll_close(cx))).await??;
    }
    Ok(())
}

pub struct MultiplexServer {
    connection: Carrier,
}

impl MultiplexServer {
    pub fn new(socket: Socket) -> Result<Self> {
        Ok(Self {
            connection: carrier(
                socket.into_relay_carrier()?,
                Mode::Server,
                usize::from(MAX_STREAMS),
            ),
        })
    }

    pub async fn accept(&mut self) -> Result<Option<Box<dyn Io>>> {
        let stream = poll_fn(|cx| self.connection.poll_next_inbound(cx))
            .await
            .transpose()?;
        Ok(stream.map(|stream| Box::new(stream.compat()) as Box<dyn Io>))
    }
}

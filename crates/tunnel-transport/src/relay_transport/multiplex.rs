//! 在已认证的工作中继承载上复用独立工作流。

use super::{RelayConnector, carriers::Carriers};
use crate::{Io, Socket};
use anyhow::{Result, bail};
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
use tunnel_protocol::binary::envelope::Protocol;
use yamux::{Config, Connection, ConnectionError, Mode, Stream};

pub(super) const MAX_STREAMS: u8 = 32;
const CLOSE_TIMEOUT: Duration = Duration::from_secs(3);
pub(super) type Carrier = Connection<Compat<Box<dyn Io>>>;
pub(super) type Open = oneshot::Sender<yamux::Result<Stream>>;

pub(super) fn carrier(io: Box<dyn Io>, mode: Mode, max_streams: usize) -> Carrier {
    let mut config = Config::default();
    config
        .set_max_num_streams(max_streams)
        .set_max_connection_receive_window(Some(max_streams * 256 * 1024));
    Connection::new(io.compat(), config, mode)
}

pub(super) struct MultiplexClient {
    peers: Carriers<Peer>,
    carriers: Arc<Semaphore>,
    max_streams: usize,
}

struct Peer {
    requests: mpsc::Sender<Open>,
    remaining: usize,
}

type PeerSlot = Mutex<Option<Peer>>;

impl MultiplexClient {
    /// 同一配置的所有复用槽共用承载上限，旧承载排空前继续占用名额
    pub(super) fn new(max_streams: u8, pool_size: u8) -> Self {
        Self {
            peers: Carriers::new(pool_size),
            carriers: Arc::new(Semaphore::new(usize::from(RelayConnector::MAX_POOL_SIZE))),
            max_streams: usize::from(max_streams),
        }
    }

    /// 分配子流并持有对应驱动，交付前如遇承载结束允许重新选择一次
    pub(super) async fn open<F>(&self, dial: impl Fn() -> F, compress: bool) -> Result<Socket>
    where
        F: Future<Output = Result<Socket>> + Send,
    {
        for _ in 0..2 {
            let (slot, requests) = self.requests(&dial).await?;
            let (send, receive) = oneshot::channel();
            match requests.try_send(send) {
                Ok(()) => match receive.await {
                    Ok(Ok(stream)) => {
                        return Ok(Socket::native(Box::new(ClientStream {
                            stream: stream.compat(),
                            _carrier: requests,
                        }))
                        .with_protocol(Protocol::Relay)
                        .with_relay_compression(compress));
                    }
                    Ok(Err(ConnectionError::Closed)) | Err(_) => {}
                    Ok(Err(error)) => return Err(error.into()),
                },
                Err(mpsc::error::TrySendError::Closed(_)) => {}
                Err(mpsc::error::TrySendError::Full(_)) => bail!("工作中继复用队列已满"),
            }
            // 子流交给调用者之前可以重建承载，此时未提交工作票据。
            let mut current = slot.lock().await;
            if current
                .as_ref()
                .is_some_and(|peer| peer.requests.same_channel(&requests))
            {
                *current = None;
            }
        }
        bail!("工作中继复用连接已结束")
    }

    /// 首选槽已排空且物理连接达到上限时，继续查找仍有子流额度的承载
    async fn requests<F>(&self, dial: &impl Fn() -> F) -> Result<(&PeerSlot, mpsc::Sender<Open>)>
    where
        F: Future<Output = Result<Socket>> + Send,
    {
        for slot in self.peers.candidates() {
            let mut current = slot.lock().await;
            if let Some(peer) = current.as_mut()
                && !peer.requests.is_closed()
            {
                let requests = peer.requests.clone();
                peer.remaining -= 1;
                // 最后一次分配即移交驱动生命周期，存量子流释放后自动排空。
                if peer.remaining == 0 {
                    *current = None;
                }
                return Ok((slot, requests));
            }
            *current = None;
            let Ok(permit) = self.carriers.clone().try_acquire_owned() else {
                continue;
            };
            let connection = carrier(
                dial().await?.into_relay_carrier()?,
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
            if self.max_streams > 1 {
                *current = Some(Peer {
                    requests: requests.clone(),
                    remaining: self.max_streams - 1,
                });
            }
            return Ok((slot, requests));
        }
        bail!("工作中继复用承载已满")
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

pub(super) async fn run_client(
    mut connection: Carrier,
    mut requests: mpsc::Receiver<Open>,
) -> Result<()> {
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

/// 驱动已认证的工作中继承载并限制每条承载累计接受的子流数
pub struct MultiplexServer {
    connection: Carrier,
    opened: u8,
}

impl MultiplexServer {
    /// 接管已完成复用协商的套接字，无法切换到字节流时返回错误
    pub fn new(socket: Socket) -> Result<Self> {
        Ok(Self {
            connection: carrier(
                socket.into_relay_carrier()?,
                Mode::Server,
                usize::from(MAX_STREAMS),
            ),
            opened: 0,
        })
    }

    /// 接受下一条数据流，继续轮询以驱动已接受的流，承载关闭时返回 `None`
    pub async fn accept(&mut self) -> Result<Option<Box<dyn Io>>> {
        loop {
            let Some(stream) = poll_fn(|cx| self.connection.poll_next_inbound(cx))
                .await
                .transpose()?
            else {
                return Ok(None);
            };
            if self.opened < MAX_STREAMS {
                self.opened += 1;
                return Ok(Some(Box::new(stream.compat())));
            }
            // 达到累计上限后仍需驱动原有子流，拒绝额外子流。
            drop(stream);
            tokio::task::consume_budget().await;
        }
    }
}

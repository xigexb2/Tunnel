//! 将一个 TCP 连接转成具有独立流控和半关闭的 SSH 通道

use std::{
    future::{Future, poll_fn},
    io,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use russh::{Channel, ChannelMsg, server};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, tcp::WriteHalf},
    sync::{Notify, OwnedSemaphorePermit},
    time::timeout,
};

use super::ForwardRoute;

const OPEN_TIMEOUT: Duration = Duration::from_secs(8);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const BUFFER_BYTES: usize = 16 * 1024;

/// 在排队、通道拨号及转发期间持有全局和会话名额
pub(in crate::ssh_gateway) struct PendingFlow {
    socket: TcpStream,
    peer: SocketAddr,
    route: ForwardRoute,
    _session_slot: OwnedSemaphorePermit,
    _global_slot: OwnedSemaphorePermit,
}

impl PendingFlow {
    /// 为 SSH 通道和目标 TCP 连接构造独立的双向数据流
    pub(super) fn new(
        socket: TcpStream,
        peer: SocketAddr,
        route: ForwardRoute,
        session_slot: OwnedSemaphorePermit,
        global_slot: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            socket,
            peer,
            route,
            _session_slot: session_slot,
            _global_slot: global_slot,
        }
    }

    /// 运行反向 TCP 转发并处理半关闭，在授权撤销或通道异常时回收连接
    pub(in crate::ssh_gateway) async fn run(self, handle: server::Handle, abort: Arc<Notify>) {
        let Self {
            socket,
            peer,
            route,
            _session_slot,
            _global_slot,
        } = self;
        if route.is_revoked() {
            return;
        }
        let open = timeout(
            OPEN_TIMEOUT,
            handle.channel_open_forwarded_tcpip(
                route.request_address.to_string(),
                route.port,
                peer.ip().to_string(),
                peer.port().into(),
            ),
        );
        tokio::pin!(open);
        let mut started = false;
        let opened = tokio::select! {
            biased;
            _ = route.revoked() => None,
            result = poll_fn(|cx| {
                started = true;
                open.as_mut().poll(cx)
            }) => Some(result),
        };
        let (opened, mut socket) = match opened {
            Some(opened) => (opened, Some(socket)),
            None if started => {
                // 已送出的通道请求仍需回收，撤权后立即释放外部套接字
                drop(socket);
                (open.await, None)
            }
            None => return,
        };
        let mut channel = match opened {
            Ok(Ok(channel)) => channel,
            Ok(Err(error)) => {
                tracing::debug!(%error, "SSH 客户端未建立反向 TCP 通道");
                return;
            }
            Err(_) => {
                // 打开的请求无独立取消消息，关闭会话回收所有未确认通道
                abort.notify_one();
                return;
            }
        };

        let result = match socket.as_mut() {
            Some(socket) => tokio::select! {
                biased;
                _ = route.revoked() => None,
                result = relay(socket, &mut channel) => Some(result),
            },
            None => None,
        };
        drop(socket);
        let needs_close = match result {
            Some(Ok(peer_closed)) => !peer_closed,
            Some(Err(error)) => {
                tracing::debug!(%error, "SSH 反向 TCP 流终止");
                true
            }
            None => {
                // 通知客户端关闭写半部，正常客户端可主动确认通道关闭
                if timeout(super::CLOSE_TIMEOUT, channel.eof()).await.is_err() {
                    abort.notify_one();
                    return;
                }
                true
            }
        };
        if needs_close {
            // 正常半关闭后先收取对端 CLOSE，让协议库释放通道账目
            let peer_closed = timeout(super::CLOSE_TIMEOUT, wait_for_close(&mut channel)).await;
            if peer_closed.is_err()
                && timeout(super::CLOSE_TIMEOUT, channel.close())
                    .await
                    .is_err()
            {
                abort.notify_one();
            }
        }
    }
}

async fn relay(socket: &mut TcpStream, channel: &mut Channel<server::Msg>) -> io::Result<bool> {
    let (mut source, mut destination) = socket.split();
    let writer = channel.make_writer();
    let uplink = transmit(&mut source, writer);
    tokio::pin!(uplink);

    // TCP 和 SSH 的 EOF 各自关闭写半部，直到两侧结束或对端关闭通道
    {
        let downlink = receive(channel, &mut destination);
        tokio::pin!(downlink);
        tokio::select! {
            result = &mut uplink => {
                result?;
                return downlink.await;
            }
            result = &mut downlink => {
                if result? {
                    return Ok(true);
                }
            }
        }
    }
    // SSH 先结束下行后仍可接收上行，但完整关闭必须立即释放转发资源。
    tokio::select! {
        result = &mut uplink => result.map(|()| false),
        () = wait_for_close(channel) => Ok(true),
    }
}

async fn transmit(
    source: &mut tokio::net::tcp::ReadHalf<'_>,
    writer: impl tokio::io::AsyncWrite,
) -> io::Result<()> {
    tokio::pin!(writer);
    let mut bytes = Box::new([0; BUFFER_BYTES]);
    loop {
        let read = match source.read(&mut bytes[..]).await {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) => {
                let _ = timeout(WRITE_TIMEOUT, writer.shutdown()).await;
                return Err(error);
            }
        };
        timeout(WRITE_TIMEOUT, writer.write_all(&bytes[..read])).await??;
    }
    timeout(WRITE_TIMEOUT, writer.shutdown()).await?
}

async fn receive(
    channel: &mut Channel<server::Msg>,
    destination: &mut WriteHalf<'_>,
) -> io::Result<bool> {
    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::Data { data } => {
                timeout(WRITE_TIMEOUT, destination.write_all(&data)).await??;
            }
            ChannelMsg::Eof => {
                destination.shutdown().await?;
                return Ok(false);
            }
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    destination.shutdown().await?;
    Ok(true)
}

async fn wait_for_close(channel: &mut Channel<server::Msg>) {
    while let Some(message) = channel.wait().await {
        if matches!(message, ChannelMsg::Close) {
            return;
        }
    }
}

//! 将一个 TCP 连接转成具有独立流控和半关闭的 SSH 通道

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use russh::{Channel, ChannelMsg, server};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, tcp::WriteHalf},
    sync::{Notify, OwnedSemaphorePermit},
    time::timeout,
};

const OPEN_TIMEOUT: Duration = Duration::from_secs(8);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const BUFFER_BYTES: usize = 16 * 1024;

/// 在排队、通道拨号及转发期间持有全局和会话名额
pub(in crate::ssh_gateway) struct PendingFlow {
    socket: TcpStream,
    peer: SocketAddr,
    request_address: Arc<str>,
    port: u32,
    _session_slot: OwnedSemaphorePermit,
    _global_slot: OwnedSemaphorePermit,
}

impl PendingFlow {
    pub(super) fn new(
        socket: TcpStream,
        peer: SocketAddr,
        request_address: Arc<str>,
        port: u32,
        session_slot: OwnedSemaphorePermit,
        global_slot: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            socket,
            peer,
            request_address,
            port,
            _session_slot: session_slot,
            _global_slot: global_slot,
        }
    }

    pub(in crate::ssh_gateway) async fn run(mut self, handle: server::Handle, abort: Arc<Notify>) {
        let open = handle.channel_open_forwarded_tcpip(
            self.request_address.to_string(),
            self.port,
            self.peer.ip().to_string(),
            self.peer.port().into(),
        );
        let mut channel = match timeout(OPEN_TIMEOUT, open).await {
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

        let needs_close = match relay(&mut self.socket, &mut channel).await {
            Ok(peer_closed) => !peer_closed,
            Err(error) => {
                tracing::debug!(%error, "SSH 反向 TCP 流终止");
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
    let downlink = receive(channel, &mut destination);
    tokio::pin!(uplink, downlink);

    // TCP 和 SSH 的 EOF 各自关闭写半部，直到两侧结束或对端关闭通道
    tokio::select! {
        result = &mut uplink => {
            result?;
            downlink.await
        }
        result = &mut downlink => {
            let peer_closed = result?;
            if !peer_closed {
                uplink.await?;
            }
            Ok(peer_closed)
        }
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

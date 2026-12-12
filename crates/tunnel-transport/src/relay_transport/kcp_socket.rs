//! 为 KCP 套接字设置并发传输需要的缓冲区。

use socket2::SockRef;
use std::{io, net::SocketAddr};
use tokio::net::UdpSocket;

const UDP_BUFFER_BYTES: usize = 512 * 1024;

pub(super) async fn bind(address: SocketAddr) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(address).await?;
    let options = SockRef::from(&socket);
    // 保留并发 KCP 窗口的批量报文。系统可按当前 UDP 缓冲区上限裁剪。
    options.set_recv_buffer_size(UDP_BUFFER_BYTES)?;
    options.set_send_buffer_size(UDP_BUFFER_BYTES)?;
    Ok(socket)
}

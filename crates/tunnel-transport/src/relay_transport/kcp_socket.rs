//! 隔离共享 KCP 监听套接字与单个对端的异步 ICMP 错误。

use socket2::SockRef;
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tokio::net::UdpSocket;

const UDP_BUFFER_BYTES: usize = 512 * 1024;

pub(super) fn client_address(peer: SocketAddr) -> SocketAddr {
    if peer.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    }
}

pub(super) async fn bind(address: SocketAddr) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(address).await?;
    let options = SockRef::from(&socket);
    // 保留并发 KCP 窗口的批量报文。系统可按当前 UDP 缓冲区上限裁剪。
    options.set_recv_buffer_size(UDP_BUFFER_BYTES)?;
    options.set_send_buffer_size(UDP_BUFFER_BYTES)?;
    Ok(socket)
}

#[cfg(not(windows))]
pub(super) fn configure_listener(_: &UdpSocket) -> io::Result<()> {
    Ok(())
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub(super) fn configure_listener(socket: &UdpSocket) -> io::Result<()> {
    use std::{os::windows::io::AsRawSocket, ptr};
    use windows_sys::{
        Win32::Networking::WinSock::{SIO_UDP_CONNRESET, SOCKET_ERROR, WSAGetLastError, WSAIoctl},
        core::BOOL,
    };

    // 单个对端关闭 UDP 端口时，屏蔽由其 ICMP 错误触发的全局接收退避。
    let report_unreachable: BOOL = 0;
    let mut bytes_returned = 0;
    // 安全：借用保证套接字句柄有效。同步调用仅访问栈上的输入和长度变量。
    let result = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_UDP_CONNRESET,
            ptr::from_ref(&report_unreachable).cast(),
            size_of::<BOOL>() as u32,
            ptr::null_mut(),
            0,
            &mut bytes_returned,
            ptr::null_mut(),
            None,
        )
    };
    if result == SOCKET_ERROR {
        // 安全：立即读取当前线程的 Winsock 错误码，不涉及指针或共享内存。
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

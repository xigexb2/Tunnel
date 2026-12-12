//! 服务监听与管理端检查采用相同的套接字绑定规则。

use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{self, SocketAddr},
};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[cfg(windows)]
#[allow(unsafe_code)]
mod wildcard;

/// 一批端口检查共享 Windows 通配监听快照。
#[derive(Default)]
pub struct ListenerProbe {
    #[cfg(windows)]
    wildcards: wildcard::Wildcards,
}

impl ListenerProbe {
    pub fn probe_tcp(&self, address: SocketAddr) -> io::Result<()> {
        self.bind(address, Type::STREAM, Protocol::TCP).map(drop)
    }

    pub fn probe_udp(&self, address: SocketAddr) -> io::Result<()> {
        self.bind(address, Type::DGRAM, Protocol::UDP).map(drop)
    }

    fn bind(&self, address: SocketAddr, kind: Type, protocol: Protocol) -> io::Result<Socket> {
        let socket = bind(address, kind, protocol)?;
        #[cfg(windows)]
        self.wildcards.check(address, kind == Type::STREAM)?;
        Ok(socket)
    }
}

/// 绑定 TCP 地址，由调用方决定何时进入监听状态。
pub fn bind_tcp(address: SocketAddr) -> io::Result<Socket> {
    ListenerProbe::default().bind(address, Type::STREAM, Protocol::TCP)
}

/// 在运行时内绑定并接管 TCP 监听套接字。
pub fn bind_tcp_listener(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = bind_tcp(address)?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

/// 为新业务预留 TCP 监听，拒绝 macOS 上通配地址与具体地址重叠。
pub fn reserve_tcp_listener(address: SocketAddr) -> io::Result<TcpListener> {
    #[cfg(target_os = "macos")]
    {
        let socket = if address.is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        };
        socket.bind(address)?;
        socket.listen(1024)
    }
    #[cfg(not(target_os = "macos"))]
    bind_tcp_listener(address)
}

/// 忽略单个连接的瞬时接入错误，监听本身出现故障时返回给调用者。
pub async fn accept_tcp(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    loop {
        match listener.accept().await {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::Interrupted
                ) =>
            {
                // 连续错误时主动让出调度预算，允许停用或关闭监听。
                tokio::task::consume_budget().await;
            }
            result => return result,
        }
    }
}

/// 绑定 UDP 地址，适用于同步检查或交给其他运行时。
pub fn bind_udp(address: SocketAddr) -> io::Result<net::UdpSocket> {
    Ok(ListenerProbe::default()
        .bind(address, Type::DGRAM, Protocol::UDP)?
        .into())
}

/// 在运行时内绑定并接管 UDP 套接字。
pub fn bind_udp_listener(address: SocketAddr) -> io::Result<UdpSocket> {
    let socket = bind_udp(address)?;
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket)?;
    configure_udp_listener(&socket)?;
    Ok(socket)
}

#[cfg(not(windows))]
pub(crate) fn configure_udp_listener(_: &UdpSocket) -> io::Result<()> {
    Ok(())
}

/// 共享监听的回包可能晚于单个访客退出，避免其 ICMP 错误中断其他访客的接收。
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn configure_udp_listener(socket: &UdpSocket) -> io::Result<()> {
    use std::{os::windows::io::AsRawSocket, ptr};
    use windows_sys::{
        Win32::Networking::WinSock::{SIO_UDP_CONNRESET, SOCKET_ERROR, WSAGetLastError, WSAIoctl},
        core::BOOL,
    };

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

fn bind(address: SocketAddr, kind: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(address), kind, Some(protocol))?;
    #[cfg(windows)]
    windows::set_exclusive(&socket)?;
    #[cfg(unix)]
    if kind == Type::STREAM {
        socket.set_reuse_address(true)?;
    }
    let result = socket.bind(&address.into());
    #[cfg(windows)]
    let result = result.map_err(windows::bind_error);
    result?;
    Ok(socket)
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use socket2::Socket;
    use std::{io, mem::size_of, os::windows::io::AsRawSocket};
    use windows_sys::Win32::Networking::WinSock as ws;

    pub(super) fn bind_error(error: io::Error) -> io::Error {
        // Windows 的排除端口及已有独占套接字都可返回 WSAEACCES。
        if error.raw_os_error() == Some(ws::WSAEACCES) {
            return io::Error::new(io::ErrorKind::AddrInUse, error);
        }
        error
    }

    pub(super) fn set_exclusive(socket: &Socket) -> io::Result<()> {
        let enabled = 1i32;
        // 安全性：调用方持有套接字，选项指针和长度对应完整的整数值。
        let result = unsafe {
            ws::setsockopt(
                socket.as_raw_socket() as usize,
                ws::SOL_SOCKET,
                ws::SO_EXCLUSIVEADDRUSE,
                (&raw const enabled).cast(),
                size_of::<i32>() as i32,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            // 安全性：读取当前线程刚刚发生的 Winsock 错误。
            Err(io::Error::from_raw_os_error(unsafe {
                ws::WSAGetLastError()
            }))
        }
    }
}

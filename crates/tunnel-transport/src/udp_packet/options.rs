//! 使用 QUIC 网络层的地址元数据，保留普通 UDP 原有的分片与报文边界。

use quinn::udp::UdpSocketState;
use std::io;
use tokio::net::UdpSocket;

pub(super) fn packet_info(socket: &UdpSocket, ipv4: bool) -> io::Result<UdpSocketState> {
    // 地址元数据和 IPv4/IPv6 分片选项彼此独立。恢复后者可保留普通业务数据报语义。
    let options = platform::options(ipv4)
        .iter()
        .filter_map(|&(level, name)| {
            platform::get(socket, level, name).map(|value| (level, name, value))
        })
        .collect::<Vec<_>>();
    let state = UdpSocketState::new(socket.into())?;
    for (level, name, value) in options {
        platform::set(socket, level, name, value)?;
    }
    Ok(state)
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod platform {
    use std::{io, mem::size_of, os::fd::AsRawFd};
    use tokio::net::UdpSocket;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn options(ipv4: bool) -> &'static [(i32, i32)] {
        const IPV4: (i32, i32) = (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER);
        const GRO: (i32, i32) = (libc::SOL_UDP, libc::UDP_GRO);
        if ipv4 {
            &[IPV4, GRO]
        } else {
            &[
                IPV4,
                GRO,
                (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER),
                (libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG),
            ]
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub(super) fn options(ipv4: bool) -> &'static [(i32, i32)] {
        if !ipv4 {
            return &[(libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG)];
        }
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        return &[(libc::IPPROTO_IP, libc::IP_DONTFRAG)];
        #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
        return &[];
    }

    pub(super) fn get(socket: &UdpSocket, level: i32, name: i32) -> Option<i32> {
        let mut value = 0i32;
        let mut len = size_of::<i32>() as libc::socklen_t;
        // SAFETY：套接字仍由调用者持有，输出缓冲区与长度均指向有效内存。
        let status = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&raw mut value).cast(),
                &mut len,
            )
        };
        (status == 0).then_some(value)
    }

    pub(super) fn set(socket: &UdpSocket, level: i32, name: i32, value: i32) -> io::Result<()> {
        // SAFETY：套接字有效，输入指针指向整个选项值。
        let status = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&raw const value).cast(),
                size_of::<i32>() as libc::socklen_t,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    use std::{io, mem::size_of, os::windows::io::AsRawSocket};
    use tokio::net::UdpSocket;
    use windows_sys::Win32::Networking::WinSock as ws;

    pub(super) fn options(ipv4: bool) -> &'static [(i32, i32)] {
        if ipv4 {
            &[(ws::IPPROTO_IP, ws::IP_DONTFRAGMENT)]
        } else {
            &[(ws::IPPROTO_IPV6, ws::IPV6_DONTFRAG)]
        }
    }

    pub(super) fn get(socket: &UdpSocket, level: i32, name: i32) -> Option<i32> {
        let mut value = 0i32;
        let mut len = size_of::<i32>() as i32;
        // SAFETY：套接字仍由调用者持有，输出缓冲区与长度均指向有效内存。
        let status = unsafe {
            ws::getsockopt(
                socket.as_raw_socket() as usize,
                level,
                name,
                (&raw mut value).cast(),
                &mut len,
            )
        };
        (status == 0).then_some(value)
    }

    pub(super) fn set(socket: &UdpSocket, level: i32, name: i32, value: i32) -> io::Result<()> {
        // SAFETY：套接字有效，输入指针指向整个选项值。
        let status = unsafe {
            ws::setsockopt(
                socket.as_raw_socket() as usize,
                level,
                name,
                (&raw const value).cast(),
                size_of::<i32>() as i32,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            // SAFETY：读取当前线程最后一次 Winsock 调用的错误码。
            Err(io::Error::from_raw_os_error(unsafe {
                ws::WSAGetLastError()
            }))
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod platform {
    use std::io;
    use tokio::net::UdpSocket;

    pub(super) fn options(_: bool) -> &'static [(i32, i32)] {
        &[]
    }
    pub(super) fn get(_: &UdpSocket, _: i32, _: i32) -> Option<i32> {
        None
    }
    pub(super) fn set(_: &UdpSocket, _: i32, _: i32, _: i32) -> io::Result<()> {
        Ok(())
    }
}

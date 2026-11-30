//! 处理 RFC 1928 方法与命令帧，以及 RFC 1929 认证帧

use super::credentials::{Credentials, MAX_FIELD_BYTES};
use crate::plugins::proxy_targets::Key;
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use zeroize::Zeroizing;

const SOCKS_VERSION: u8 = 5;
const AUTH_VERSION: u8 = 1;
const USER_PASSWORD: u8 = 2;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;
pub(super) const IPV4: u8 = 1;
pub(super) const DOMAIN: u8 = 3;
pub(super) const IPV6: u8 = 4;

pub(super) enum Request {
    Connect(Key),
    Bind(Key),
    Associate(SocketAddr),
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum Reply {
    Succeeded = 0,
    GeneralFailure = 1,
    NotAllowed = 2,
    NetworkUnreachable = 3,
    HostUnreachable = 4,
    ConnectionRefused = 5,
    CommandNotSupported = 7,
    AddressNotSupported = 8,
}

impl Reply {
    pub(super) fn for_connect_error(kind: io::ErrorKind) -> Self {
        match kind {
            io::ErrorKind::PermissionDenied => Self::NotAllowed,
            io::ErrorKind::NetworkUnreachable => Self::NetworkUnreachable,
            io::ErrorKind::HostUnreachable | io::ErrorKind::TimedOut => Self::HostUnreachable,
            io::ErrorKind::ConnectionRefused => Self::ConnectionRefused,
            _ => Self::GeneralFailure,
        }
    }
}

pub(super) async fn authenticate(socket: &mut TcpStream, auth: &Credentials) -> io::Result<bool> {
    let mut header = [0; 2];
    socket.read_exact(&mut header).await?;
    let [version, count] = header;
    if version != SOCKS_VERSION {
        return Ok(false);
    }
    let mut offered = [0; MAX_FIELD_BYTES];
    let offered = &mut offered[..usize::from(count)];
    socket.read_exact(offered).await?;
    if !offered.contains(&USER_PASSWORD) {
        socket
            .write_all(&[SOCKS_VERSION, NO_ACCEPTABLE_METHOD])
            .await?;
        return Ok(false);
    }
    socket.write_all(&[SOCKS_VERSION, USER_PASSWORD]).await?;
    let success = read_credentials(socket, auth).await?;
    socket
        .write_all(&[AUTH_VERSION, u8::from(!success)])
        .await?;
    Ok(success)
}

async fn read_credentials(socket: &mut TcpStream, auth: &Credentials) -> io::Result<bool> {
    let mut header = [0; 2];
    socket.read_exact(&mut header).await?;
    let [version, username_len] = header;
    if version != AUTH_VERSION || username_len == 0 {
        return Ok(false);
    }
    let mut username = Zeroizing::new([0; MAX_FIELD_BYTES]);
    let username = &mut username[..usize::from(username_len)];
    socket.read_exact(username).await?;
    let password_len = socket.read_u8().await?;
    if password_len == 0 {
        return Ok(false);
    }
    let mut password = Zeroizing::new([0; MAX_FIELD_BYTES]);
    let password = &mut password[..usize::from(password_len)];
    socket.read_exact(password).await?;
    Ok(auth.matches(username, password))
}

pub(super) async fn read_request(socket: &mut TcpStream) -> io::Result<Result<Request, Reply>> {
    let mut header = [0; 4];
    socket.read_exact(&mut header).await?;
    let [version, command, reserved, address_type] = header;
    if version != SOCKS_VERSION || reserved != 0 {
        return Ok(Err(Reply::GeneralFailure));
    }
    let (key, address) = match address_type {
        IPV4 => {
            let mut address = [0; 4];
            socket.read_exact(&mut address).await?;
            let address = SocketAddr::new(Ipv4Addr::from(address).into(), socket.read_u16().await?);
            (Key::from_ip(address.ip(), address.port()), Some(address))
        }
        IPV6 => {
            let mut address = [0; 16];
            socket.read_exact(&mut address).await?;
            let address = SocketAddr::new(Ipv6Addr::from(address).into(), socket.read_u16().await?);
            (Key::from_ip(address.ip(), address.port()), Some(address))
        }
        DOMAIN => {
            let length = usize::from(socket.read_u8().await?);
            let mut address = [0; MAX_FIELD_BYTES];
            let address = &mut address[..length];
            socket.read_exact(address).await?;
            let port = socket.read_u16().await?;
            (
                std::str::from_utf8(address)
                    .ok()
                    .and_then(|domain| Key::from_domain(domain, port)),
                None,
            )
        }
        _ => return Ok(Err(Reply::AddressNotSupported)),
    };
    // 读完格式正确的请求后再拒绝不支持的命令，使对端可以正常读取错误响应
    Ok(match command {
        1 => key.map(Request::Connect).ok_or(Reply::AddressNotSupported),
        2 => key.map(Request::Bind).ok_or(Reply::AddressNotSupported),
        3 => address
            .map(Request::Associate)
            .ok_or(Reply::AddressNotSupported),
        _ => Err(Reply::CommandNotSupported),
    })
}

pub(super) async fn write_reply(
    socket: &mut TcpStream,
    reply: Reply,
    bound: Option<SocketAddr>,
) -> io::Result<()> {
    let mut message = [0; 22];
    message[0] = SOCKS_VERSION;
    message[1] = reply as u8;
    let length = 3 + match bound {
        Some(bound) => write_address(bound, &mut message[3..]),
        None => write_address(SocketAddr::from(([0, 0, 0, 0], 0)), &mut message[3..]),
    };
    socket.write_all(&message[..length]).await
}

pub(super) fn write_address(address: SocketAddr, output: &mut [u8]) -> usize {
    match address {
        SocketAddr::V4(address) => {
            output[0] = IPV4;
            output[1..5].copy_from_slice(&address.ip().octets());
            output[5..7].copy_from_slice(&address.port().to_be_bytes());
            7
        }
        SocketAddr::V6(address) => {
            output[0] = IPV6;
            output[1..17].copy_from_slice(&address.ip().octets());
            output[17..19].copy_from_slice(&address.port().to_be_bytes());
            19
        }
    }
}

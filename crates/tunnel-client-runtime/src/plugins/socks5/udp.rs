//! SOCKS5 UDP 关联由已认证的 TCP 连接持有，只向配置内的固定目标发送。

use super::{
    protocol::{self, DOMAIN, IPV4, IPV6, Reply},
    reply,
};
use crate::plugins::proxy_targets::{Key, Targets};
use anyhow::Result;
use std::{
    collections::HashMap,
    future::pending,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpStream, UdpSocket},
    time::{Instant, sleep_until},
};

const UDP_MAX: usize = 65_507;
const IDLE: Duration = Duration::from_secs(60);
const MAX_CREDIT: usize = UDP_MAX * 2;
const OVERHEAD: usize = 48;

pub(super) async fn serve(
    control: &mut TcpStream,
    requested: SocketAddr,
    targets: &Targets,
) -> Result<()> {
    let peer = control.peer_addr()?;
    let peer_ip = peer.ip().to_canonical();
    if !requested.ip().is_unspecified() && requested.ip().to_canonical() != peer_ip {
        return reply(control, Reply::NotAllowed, None).await;
    }
    let listening = SocketAddr::new(control.local_addr()?.ip(), 0);
    let client = match UdpSocket::bind(listening).await {
        Ok(client) => client,
        Err(error) => return reply(control, Reply::for_connect_error(error.kind()), None).await,
    };
    reply(control, Reply::Succeeded, Some(client.local_addr()?)).await?;
    let mut source_port = requested.port();
    let mut outbound_v4 = None;
    let mut outbound_v6 = None;
    let mut credit = HashMap::<SocketAddr, usize>::new();
    let mut from_client = vec![0; UDP_MAX + 1];
    let mut from_v4 = vec![0; UDP_MAX + 1];
    let mut from_v6 = vec![0; UDP_MAX + 1];
    let mut response = vec![0; UDP_MAX];
    let idle = sleep_until(Instant::now() + IDLE);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            // TCP 断开或收到非协议数据时同步释放全部 UDP 套接字。
            _ = control.read_u8() => return Ok(()),
            _ = &mut idle => return Ok(()),
            packet = client.recv_from(&mut from_client) => {
                let Some((size, client_source)) = receive_result(packet)? else { continue };
                if size > UDP_MAX
                    || client_source.ip().to_canonical() != peer_ip
                    || source_port != 0 && source_port != client_source.port()
                {
                    continue;
                }
                let Some((key, payload)) = decode(&from_client[..size]) else { continue };
                let Some(target) = targets.get(&key) else { continue };
                let (slot, address) = if target.is_ipv4() {
                    (&mut outbound_v4, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
                } else {
                    (&mut outbound_v6, SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))
                };
                if slot.is_none() {
                    *slot = UdpSocket::bind(address).await.ok();
                }
                let Some(outbound) = slot else { continue };
                if outbound.send_to(payload, target).await.is_err() {
                    continue;
                }
                // RFC 1928 允许端口未知。只在第一个通过固定目标授权的报文上锁定来源。
                source_port = client_source.port();
                let balance = credit.entry(target).or_default();
                *balance = (*balance + (payload.len() + OVERHEAD) * 16).min(MAX_CREDIT);
                idle.as_mut().reset(Instant::now() + IDLE);
            }
            packet = receive(outbound_v4.as_ref(), &mut from_v4) => {
                if let Some((size, target)) = receive_result(packet)? {
                    download(&client, SocketAddr::new(peer.ip(), source_port), &mut credit,
                        target, &from_v4[..size], &mut response).await?;
                }
            }
            packet = receive(outbound_v6.as_ref(), &mut from_v6) => {
                if let Some((size, target)) = receive_result(packet)? {
                    download(&client, SocketAddr::new(peer.ip(), source_port), &mut credit,
                        target, &from_v6[..size], &mut response).await?;
                }
            }
        }
    }
}

async fn receive(socket: Option<&UdpSocket>, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buffer).await,
        None => pending().await,
    }
}

fn receive_result(
    result: io::Result<(usize, SocketAddr)>,
) -> io::Result<Option<(usize, SocketAddr)>> {
    match result {
        Ok(packet) => Ok(Some(packet)),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn decode(packet: &[u8]) -> Option<(Key, &[u8])> {
    // 当前端点只接收完整数据报，分片和保留位非零均丢弃。
    let [0, 0, 0, address_type, rest @ ..] = packet else {
        return None;
    };
    let (address, port, body) = match *address_type {
        IPV4 => {
            let [a, b, c, d, high, low, body @ ..] = rest else {
                return None;
            };
            (
                Ipv4Addr::new(*a, *b, *c, *d).into(),
                u16::from_be_bytes([*high, *low]),
                body,
            )
        }
        IPV6 => {
            let (address, rest) = rest.split_at_checked(16)?;
            let [high, low, body @ ..] = rest else {
                return None;
            };
            let address: [u8; 16] = address.try_into().ok()?;
            (
                Ipv6Addr::from(address).into(),
                u16::from_be_bytes([*high, *low]),
                body,
            )
        }
        DOMAIN => {
            let (&length, rest) = rest.split_first()?;
            let (name, rest) = rest.split_at_checked(usize::from(length))?;
            let [high, low, body @ ..] = rest else {
                return None;
            };
            let name = std::str::from_utf8(name).ok()?;
            return Some((
                Key::from_domain(name, u16::from_be_bytes([*high, *low]))?,
                body,
            ));
        }
        _ => return None,
    };
    Some((Key::from_ip(address, port)?, body))
}

async fn download(
    socket: &UdpSocket,
    source: SocketAddr,
    credit: &mut HashMap<SocketAddr, usize>,
    target: SocketAddr,
    payload: &[u8],
    buffer: &mut [u8],
) -> io::Result<()> {
    let target = SocketAddr::new(target.ip().to_canonical(), target.port());
    let Some(balance) = credit.get_mut(&target) else {
        return Ok(());
    };
    let Some(remaining) = balance.checked_sub(payload.len() + OVERHEAD) else {
        return Ok(());
    };
    let header = 3 + protocol::write_address(target, &mut buffer[3..]);
    let Some(body) = buffer.get_mut(header..header + payload.len()) else {
        return Ok(());
    };
    body.copy_from_slice(payload);
    match socket
        .send_to(&buffer[..header + payload.len()], source)
        .await
    {
        Ok(_) => *balance = remaining,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
            ) => {}
        Err(error) => return Err(error),
    }
    Ok(())
}

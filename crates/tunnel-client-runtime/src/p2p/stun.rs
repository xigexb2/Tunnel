//! 使用直连套接字向管理员配置的 STUN 服务做有界绑定探测

use futures_util::{StreamExt, stream::FuturesUnordered};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    env,
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::{UdpSocket, lookup_host},
    time::{Instant, interval_at, timeout},
};
use tunnel_protocol::p2p::usable_alternate;

const STUN_SERVER: &str = "TUNNEL_P2P_STUN_SERVER";
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const HEADER_LEN: usize = 20;
const BUDGET: Duration = Duration::from_millis(320);
const RETRY: Duration = Duration::from_millis(120);
const MAX_SERVERS: usize = 4;
const MAX_ENDPOINTS_PER_SERVER: usize = 2;

pub(super) async fn discover(socket: &UdpSocket, ipv4: bool) -> Option<SocketAddr> {
    let server = env::var(STUN_SERVER).ok()?;
    if server.len() > 512 {
        return None;
    }
    timeout(BUDGET, discover_at(socket, ipv4, &server))
        .await
        .ok()
        .flatten()
}

async fn discover_at(socket: &UdpSocket, ipv4: bool, servers: &str) -> Option<SocketAddr> {
    let mut resolving: FuturesUnordered<_> = servers
        .split(',')
        .map(str::trim)
        .filter(|server| !server.is_empty())
        .take(MAX_SERVERS)
        .map(lookup_host)
        .collect();
    let random = SystemRandom::new();
    let mut requests = Vec::with_capacity(MAX_SERVERS * MAX_ENDPOINTS_PER_SERVER);
    let mut clock = interval_at(Instant::now() + RETRY, RETRY);
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut bytes = [0_u8; 1500];
    while !resolving.is_empty() || !requests.is_empty() {
        tokio::select! {
            Some(resolved) = resolving.next(), if !resolving.is_empty() => {
                let Ok(addresses) = resolved else { continue; };
                let endpoints = addresses.filter(|address| {
                    address.is_ipv4() == ipv4
                        && address.port() != 0
                        && !address.ip().is_unspecified()
                        && !address.ip().is_multicast()
                });
                for endpoint in endpoints.take(MAX_ENDPOINTS_PER_SERVER) {
                    if requests.iter().any(|&(address, _)| address == endpoint) {
                        continue;
                    }
                    let mut request = [0_u8; HEADER_LEN];
                    request[..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
                    request[4..8].copy_from_slice(&COOKIE);
                    random.fill(&mut request[8..]).ok()?;
                    // 每个端点独立生成事务号，解析成功后立即发出首包。
                    let _ = socket.send_to(&request, endpoint).await;
                    requests.push((endpoint, request));
                }
            }
            _ = clock.tick(), if !requests.is_empty() => {
                for (endpoint, request) in &requests {
                    let _ = socket.send_to(request, endpoint).await;
                }
            }
            result = socket.recv_from(&mut bytes), if !requests.is_empty() => {
                let (length, source) = match result {
                    Ok(received) => received,
                    Err(error) if matches!(error.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused) => continue,
                    Err(_) => return None,
                };
                if let Some((_, request)) = requests.iter().find(|(endpoint, _)| *endpoint == source)
                    && let Some(address) = parse_response(&bytes[..length], request)
                    && address.is_ipv4() == ipv4
                    && usable_alternate(address)
                {
                    return Some(address);
                }
            }
        }
    }
    None
}

fn read_u16(input: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(input.get(..2)?.try_into().ok()?))
}

fn parse_response(input: &[u8], request: &[u8; HEADER_LEN]) -> Option<SocketAddr> {
    if read_u16(input)? != BINDING_SUCCESS || input.get(4..HEADER_LEN)? != &request[4..] {
        return None;
    }
    let body = input.get(HEADER_LEN..)?;
    if body.len() != usize::from(read_u16(input.get(2..)?)?) || !body.len().is_multiple_of(4) {
        return None;
    }
    let mut attributes = body;
    let mut mapped = None;
    while !attributes.is_empty() {
        let kind = read_u16(attributes)?;
        let length = usize::from(read_u16(attributes.get(2..)?)?);
        let value = attributes.get(4..4 + length)?;
        if kind == XOR_MAPPED_ADDRESS {
            if mapped.is_some() {
                return None;
            }
            mapped = Some(parse_address(value, &request[4..])?);
        }
        attributes = attributes.get(4 + length.next_multiple_of(4)..)?;
    }
    mapped
}

fn parse_address(value: &[u8], mask: &[u8]) -> Option<SocketAddr> {
    if *value.first()? != 0 {
        return None;
    }
    let port = read_u16(value.get(2..)?)? ^ u16::from_be_bytes([COOKIE[0], COOKIE[1]]);
    let family = *value.get(1)?;
    let octets = value.get(4..)?;
    let ip = match (family, octets.len()) {
        (1, 4) => IpAddr::V4(Ipv4Addr::from(unmask::<4>(octets, mask))),
        (2, 16) => IpAddr::V6(Ipv6Addr::from(unmask::<16>(octets, mask))),
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

fn unmask<const LENGTH: usize>(bytes: &[u8], mask: &[u8]) -> [u8; LENGTH] {
    let mut address = [0_u8; LENGTH];
    for ((output, value), mask) in address.iter_mut().zip(bytes).zip(mask) {
        *output = value ^ mask;
    }
    address
}

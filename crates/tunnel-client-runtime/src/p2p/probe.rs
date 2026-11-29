//! 保留同一个 UDP 套接字给探测、预热和 QUIC 握手

use anyhow::{Context, Result, bail, ensure};
use std::{net::SocketAddr, time::Duration};
use tokio::{net::UdpSocket, time::interval};
use tunnel_protocol::{
    Response,
    p2p::{PROBE_LEN, parse_probe, probe_packet},
};
use tunnel_transport::{self as wire, Socket};
use uuid::Uuid;

const RETRY: Duration = Duration::from_millis(70);
const PUNCH: &[u8] = b"XP02";

pub(super) async fn exchange(
    control: &mut Socket,
) -> Result<(UdpSocket, Uuid, SocketAddr, Vec<u8>)> {
    let (endpoint, ticket) = match wire::receive(control).await? {
        Response::P2pProbe { endpoint, ticket } => (endpoint, ticket),
        Response::Error { message } => bail!("{message}"),
        _ => bail!("探测入口响应无效"),
    };
    ensure!(
        endpoint.port() != 0 && !endpoint.ip().is_unspecified() && !endpoint.ip().is_multicast(),
        "探测入口地址无效"
    );
    let bind = if endpoint.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let udp = UdpSocket::bind(bind)
        .await
        .context("绑定本地 XTCP 探测套接字")?;
    let request = probe_packet(ticket, Uuid::nil());
    let answer = challenge(&udp, endpoint, ticket, &request).await?;
    let response = wire::receive(control);
    tokio::pin!(response);
    let mut clock = interval(RETRY);
    loop {
        tokio::select! {
            result = &mut response => match result? {
                Response::P2pPeer { access_id, address, trust } => {
                    ensure!(address.port() != 0 && address.is_ipv4() == endpoint.is_ipv4()
                        && !address.ip().is_unspecified() && !address.ip().is_multicast(), "直连对端地址无效");
                    return Ok((udp, access_id, address, trust));
                }
                Response::Error { message } => bail!("{message}"),
                _ => bail!("直连对端响应无效"),
            },
            _ = clock.tick() => { udp.send_to(&answer, endpoint).await?; }
        }
    }
}

async fn challenge(
    udp: &UdpSocket,
    endpoint: SocketAddr,
    ticket: Uuid,
    request: &[u8; PROBE_LEN],
) -> Result<[u8; PROBE_LEN]> {
    let mut clock = interval(RETRY);
    let mut buffer = [0; 1500];
    loop {
        tokio::select! {
            _ = clock.tick() => { udp.send_to(request, endpoint).await?; }
            result = udp.recv_from(&mut buffer) => {
                let (length, source) = result?;
                if source == endpoint && let Some((id, answer)) = parse_probe(&buffer[..length])
                    && id == ticket && !answer.is_nil()
                {
                    return Ok(probe_packet(ticket, answer));
                }
            }
        }
    }
}

pub(super) async fn punch(socket: &UdpSocket, peer: SocketAddr) -> Result<()> {
    let mut clock = interval(RETRY);
    loop {
        clock.tick().await;
        socket.send_to(PUNCH, peer).await?;
    }
}

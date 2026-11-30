//! 仅接受显式信任的 TCP 上游发送的 PROXY v1/v2 头。

use anyhow::{Context, Result, bail, ensure};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{io::AsyncReadExt, net::TcpStream, time::timeout};

const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const V1_LIMIT: usize = 107;
const V2_LIMIT: usize = 512;
const HEADER_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Default)]
pub struct TrustedProxyPeers(Arc<[IpAddr]>);

impl TrustedProxyPeers {
    pub fn new(peers: Vec<IpAddr>) -> Result<Self> {
        ensure!(peers.len() <= 64, "每种业务最多可信任 64 个代理地址");
        let mut peers: Vec<_> = peers.into_iter().map(|ip| ip.to_canonical()).collect();
        ensure!(
            peers
                .iter()
                .all(|ip| !ip.is_unspecified() && !ip.is_multicast()),
            "可信代理需要具体的单播 IP 地址"
        );
        peers.sort_unstable();
        peers.dedup();
        Ok(Self(peers.into()))
    }

    pub(crate) async fn connection_addresses(
        &self,
        stream: &mut TcpStream,
        peer: SocketAddr,
    ) -> Result<(SocketAddr, SocketAddr)> {
        let socket = (peer, stream.local_addr()?);
        if self.0.binary_search(&peer.ip().to_canonical()).is_err() {
            return Ok(socket);
        }
        let addresses = timeout(HEADER_TIMEOUT, read_header(stream))
            .await
            .context("等待可信代理 PROXY 头超时")??;
        Ok(addresses.unwrap_or(socket))
    }
}

async fn read_header(stream: &mut TcpStream) -> Result<Option<(SocketAddr, SocketAddr)>> {
    match stream.read_u8().await? {
        b'P' => read_v1(stream).await,
        b'\r' => read_v2(stream).await,
        _ => bail!("可信代理没有提供有效 PROXY 头"),
    }
}

async fn read_v1(stream: &mut TcpStream) -> Result<Option<(SocketAddr, SocketAddr)>> {
    let mut bytes = [0; V1_LIMIT];
    bytes[0] = b'P';
    for offset in 1..V1_LIMIT {
        bytes[offset] = stream.read_u8().await?;
        if bytes[offset] == b'\n' {
            let line = std::str::from_utf8(&bytes[..=offset])?;
            let line = line.strip_suffix("\r\n").context("PROXY v1 结尾无效")?;
            let mut fields = line.split(' ');
            ensure!(fields.next() == Some("PROXY"), "PROXY v1 标识无效");
            let family = fields.next().context("PROXY v1 缺少地址族")?;
            if family == "UNKNOWN" {
                return Ok(None);
            }
            let source: IpAddr = fields.next().context("PROXY v1 缺少来源地址")?.parse()?;
            let destination: IpAddr = fields.next().context("PROXY v1 缺少目标地址")?.parse()?;
            let source_port = fields.next().context("PROXY v1 缺少来源端口")?.parse()?;
            let destination_port = fields.next().context("PROXY v1 缺少目标端口")?.parse()?;
            ensure!(fields.next().is_none(), "PROXY v1 参数数量无效");
            ensure!(
                match family {
                    "TCP4" => source.is_ipv4() && destination.is_ipv4(),
                    "TCP6" => source.is_ipv6() && destination.is_ipv6(),
                    _ => false,
                },
                "PROXY v1 不是有效 TCP 地址族"
            );
            return validate(
                SocketAddr::new(source, source_port),
                SocketAddr::new(destination, destination_port),
            )
            .map(Some);
        }
    }
    bail!("PROXY v1 超过头部长度上限")
}

async fn read_v2(stream: &mut TcpStream) -> Result<Option<(SocketAddr, SocketAddr)>> {
    let mut header = [0; 16];
    header[0] = b'\r';
    stream.read_exact(&mut header[1..]).await?;
    ensure!(&header[..12] == V2_SIGNATURE, "PROXY v2 标识无效");
    let mode = header[12];
    ensure!(matches!(mode, 0x20 | 0x21), "PROXY v2 版本或命令无效");
    let len = usize::from(u16::from_be_bytes([header[14], header[15]]));
    ensure!(len <= V2_LIMIT, "PROXY v2 超过头部长度上限");
    let mut bytes = [0; V2_LIMIT];
    stream.read_exact(&mut bytes[..len]).await?;
    if mode == 0x20 {
        return Ok(None);
    }
    let (source, destination, offset) = match header[13] {
        0x11 if len >= 12 => {
            let source: [u8; 4] = bytes[..4].try_into()?;
            let destination: [u8; 4] = bytes[4..8].try_into()?;
            (
                IpAddr::from(Ipv4Addr::from(source)),
                IpAddr::from(Ipv4Addr::from(destination)),
                8,
            )
        }
        0x21 if len >= 36 => {
            let source: [u8; 16] = bytes[..16].try_into()?;
            let destination: [u8; 16] = bytes[16..32].try_into()?;
            (
                IpAddr::from(Ipv6Addr::from(source)),
                IpAddr::from(Ipv6Addr::from(destination)),
                32,
            )
        }
        _ => bail!("PROXY v2 不是有效的 TCP 地址族"),
    };
    let source_port = u16::from_be_bytes(bytes[offset..offset + 2].try_into()?);
    let destination_port = u16::from_be_bytes(bytes[offset + 2..offset + 4].try_into()?);
    validate(
        SocketAddr::new(source, source_port),
        SocketAddr::new(destination, destination_port),
    )
    .map(Some)
}

fn validate(source: SocketAddr, destination: SocketAddr) -> Result<(SocketAddr, SocketAddr)> {
    ensure!(
        [source, destination]
            .iter()
            .all(|address| address.port() != 0
                && !address.ip().is_unspecified()
                && !address.ip().is_multicast()),
        "PROXY 需要有效的单播地址与端口"
    );
    Ok((source, destination))
}

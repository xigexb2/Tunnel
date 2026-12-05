//! 读取显式信任的 TCP 上游发送的二进制 PROXY v2 头。

use anyhow::{Context, Result, bail, ensure};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{io::AsyncReadExt, net::TcpStream, time::timeout};

const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const V2_LIMIT: usize = 512;
const HEADER_TIMEOUT: Duration = Duration::from_secs(3);

/// 可信上游的规范化 IP 集合，克隆共享不可变地址列表
#[derive(Clone, Default)]
pub struct TrustedProxyPeers(Arc<[IpAddr]>);

impl TrustedProxyPeers {
    /// 规范化、去重并校验最多 64 个具体单播地址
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

    /// 用套接字对端的实际 IP 判定是否接受其声明的来源和目的地
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.binary_search(&ip.to_canonical()).is_ok()
    }

    /// 可信对端须在三秒内提交 PROXY v2 头，`LOCAL` 保留原套接字地址
    ///
    /// 解析失败可能已消费部分头部，调用方应关闭连接
    pub(crate) async fn connection_addresses(
        &self,
        stream: &mut TcpStream,
        peer: SocketAddr,
    ) -> Result<(SocketAddr, SocketAddr)> {
        let socket = (peer, stream.local_addr()?);
        if !self.contains(peer.ip()) {
            return Ok(socket);
        }
        let addresses = timeout(HEADER_TIMEOUT, read_header(stream))
            .await
            .context("等待可信代理 PROXY 头超时")??;
        Ok(addresses.unwrap_or(socket))
    }
}

async fn read_header(stream: &mut TcpStream) -> Result<Option<(SocketAddr, SocketAddr)>> {
    let mut header = [0; 16];
    header[0] = stream.read_u8().await?;
    ensure!(header[0] == V2_SIGNATURE[0], "PROXY v2 标识无效");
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

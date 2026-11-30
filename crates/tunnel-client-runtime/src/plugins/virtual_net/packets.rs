//! 使用定长前缀和固定缓冲区转发经过地址约束的单个 IP 包

use super::{Addresses, Device};
use anyhow::{Context, anyhow};
use std::{io, net::IpAddr, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split},
    time::timeout,
};

pub(super) const MTU: usize = 1420;
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) enum TransferError {
    Device(io::Error),
    Peer(anyhow::Error),
}

pub(super) async fn run(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    device: &Device,
    addresses: Addresses,
) -> Result<(), TransferError> {
    let [local, peer] = addresses.endpoints();
    let (mut reader, mut writer) = split(stream);
    let upload = async {
        let mut frame = [0; MTU + 3];
        loop {
            let len = device
                .recv(&mut frame[2..])
                .await
                .map_err(TransferError::Device)?;
            if len == 0 {
                return Err(TransferError::Device(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "虚拟接口已关闭",
                )));
            }
            if !valid(&frame[2..len + 2], local, peer) {
                continue;
            }
            frame[..2].copy_from_slice(&(len as u16).to_be_bytes());
            timeout(WRITE_TIMEOUT, writer.write_all(&frame[..len + 2]))
                .await
                .context("发送虚拟网络数据包超时")
                .map_err(TransferError::Peer)?
                .context("无法发送虚拟网络数据包")
                .map_err(TransferError::Peer)?;
        }
    };
    let download = async {
        let mut packet = [0; MTU];
        loop {
            let len = reader
                .read_u16()
                .await
                .context("虚拟网络对端已断开")
                .map_err(TransferError::Peer)? as usize;
            if !(20..=MTU).contains(&len) {
                return Err(TransferError::Peer(anyhow!("虚拟网络数据包长度不合法")));
            }
            reader
                .read_exact(&mut packet[..len])
                .await
                .context("读取完整虚拟网络数据包")
                .map_err(TransferError::Peer)?;
            if !valid(&packet[..len], peer, local) {
                return Err(TransferError::Peer(anyhow!(
                    "虚拟网络数据包超出地址或协议范围"
                )));
            }
            let written = device
                .send(&packet[..len])
                .await
                .map_err(TransferError::Device)?;
            if written != len {
                return Err(TransferError::Device(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "虚拟接口未接收完整数据包",
                )));
            }
        }
    };
    tokio::select! {
        result = upload => result,
        result = download => result,
    }
}

fn valid(packet: &[u8], source: IpAddr, destination: IpAddr) -> bool {
    if packet.len() > MTU {
        return false;
    }
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) if packet.len() >= 20 => {
            // 无 IP 选项及分片，仅转发本地端点可接收的 TCP、UDP 与 ICMP
            packet[0] == 0x45
                && usize::from(u16::from_be_bytes([packet[2], packet[3]])) == packet.len()
                && u16::from_be_bytes([packet[6], packet[7]]) & 0xbfff == 0
                && matches!(packet[9], 1 | 6 | 17)
                && packet[12..16] == source.octets()
                && packet[16..20] == destination.octets()
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) if packet.len() >= 40 => {
            // 拒绝扩展头，避免引入额外路由语义
            packet[0] >> 4 == 6
                && usize::from(u16::from_be_bytes([packet[4], packet[5]])) + 40 == packet.len()
                && matches!(packet[6], 6 | 17 | 58)
                && packet[8..24] == source.octets()
                && packet[24..40] == destination.octets()
        }
        _ => false,
    }
}

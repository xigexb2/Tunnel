//! FRP UDP 工作连接中的 JSON 与二进制数据报。

use crate::framing::{MAX_V1_PAYLOAD, MAX_V2_PAYLOAD, V2_MESSAGE};
use crate::messages::MessageType;
use crate::{Error, Ping, WireProtocol};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// FRP v2 二进制数据报支持的最大内容长度（字节）
pub const MAX_DATAGRAM: usize = 65_507;
const V2_JSON: u16 = 13;
const V2_BINARY: u16 = 19;

/// 保留 FRP 报文中的 UDP 地址及其 IPv6 区域标识
#[derive(Clone, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct UdpAddress {
    #[serde(rename = "IP")]
    pub ip: IpAddr,
    pub port: u16,
    #[serde(default)]
    pub zone: String,
}

impl From<SocketAddr> for UdpAddress {
    fn from(value: SocketAddr) -> Self {
        let ip = value.ip().to_canonical();
        let zone = match value {
            SocketAddr::V6(addr) if ip.is_ipv6() && addr.scope_id() != 0 => {
                addr.scope_id().to_string()
            }
            _ => String::new(),
        };
        Self {
            ip,
            port: value.port(),
            zone,
        }
    }
}

/// 一个 UDP 数据报及其转发关联地址
#[derive(Debug)]
pub struct Packet {
    pub content: Vec<u8>,
    pub local: Option<UdpAddress>,
    pub remote: UdpAddress,
}

#[derive(Deserialize, Serialize)]
struct PacketJson {
    #[serde(rename = "c", default, skip_serializing_if = "String::is_empty")]
    content: String,
    #[serde(rename = "l", skip_serializing_if = "Option::is_none")]
    local: Option<UdpAddress>,
    #[serde(rename = "r")]
    remote: UdpAddress,
}

/// 复用已建立工作连接的 wire 版本。UDP 工作流无额外连接前缀
#[derive(Clone, Copy)]
pub struct PacketCodec {
    protocol: WireProtocol,
    binary: bool,
}

impl PacketCodec {
    pub fn new(protocol: WireProtocol, binary: bool) -> Self {
        Self {
            protocol,
            binary: protocol == WireProtocol::V2 && binary,
        }
    }

    /// 读取单个数据报，返回 `None` 表示收到保活 Ping
    pub async fn read(
        &self,
        stream: &mut (impl AsyncRead + Unpin),
    ) -> Result<Option<Packet>, Error> {
        let (size, frame_type, limit) = match self.protocol {
            WireProtocol::V1 => {
                let frame_type = stream.read_u8().await?;
                let size = stream.read_u64().await?;
                (size, Some(frame_type), MAX_V1_PAYLOAD)
            }
            WireProtocol::V2 => {
                let frame_type = stream.read_u16().await?;
                let flags = stream.read_u16().await?;
                if flags != 0 {
                    return Err(Error::UnsupportedFlags(flags));
                }
                if frame_type != V2_MESSAGE {
                    return Err(Error::MessageTypeMismatch);
                }
                (u64::from(stream.read_u32().await?), None, MAX_V2_PAYLOAD)
            }
        };
        if size > limit as u64 {
            return Err(Error::FrameTooLarge(
                usize::try_from(size).unwrap_or(usize::MAX),
            ));
        }
        let mut frame = vec![0; size as usize];
        stream.read_exact(&mut frame).await?;
        let (kind, body) = match frame_type {
            Some(kind) if kind == MessageType::Ping.v1() => {
                (MessageType::Ping.v2(), frame.as_slice())
            }
            Some(b'u') => (V2_JSON, frame.as_slice()),
            Some(kind) => return Err(Error::UnknownV1Type(kind)),
            None if frame.len() >= 2 => (u16::from_be_bytes([frame[0], frame[1]]), &frame[2..]),
            None => return Err(Error::MessageTypeMismatch),
        };
        match kind {
            kind if kind == MessageType::Ping.v2() => {
                serde_json::from_slice::<Ping>(body)?;
                Ok(None)
            }
            V2_JSON if !self.binary => {
                let packet: PacketJson = serde_json::from_slice(body)?;
                let content = STANDARD.decode(packet.content).map_err(invalid)?;
                Ok(Some(Packet {
                    content,
                    local: packet.local,
                    remote: packet.remote,
                }))
            }
            V2_BINARY if self.binary => Ok(Some(read_binary(body)?)),
            _ => Err(Error::MessageTypeMismatch),
        }
    }

    /// 写入一个数据报。过长的数据报会返回 `FrameTooLarge`
    pub async fn write(
        &self,
        stream: &mut (impl AsyncWrite + Unpin),
        packet: &Packet,
    ) -> Result<(), Error> {
        let mut frame = Vec::with_capacity(packet.content.len() + 32);
        let kind = if self.binary { V2_BINARY } else { V2_JSON };
        if self.protocol == WireProtocol::V2 {
            frame.extend_from_slice(&kind.to_be_bytes());
        }
        if self.binary {
            write_binary(&mut frame, packet)?;
        } else {
            serde_json::to_writer(
                &mut frame,
                &PacketJson {
                    content: STANDARD.encode(&packet.content),
                    local: packet.local.clone(),
                    remote: packet.remote.clone(),
                },
            )?;
        }
        let limit = match self.protocol {
            WireProtocol::V1 => MAX_V1_PAYLOAD,
            WireProtocol::V2 => MAX_V2_PAYLOAD,
        };
        if frame.len() > limit {
            return Err(Error::FrameTooLarge(frame.len()));
        }
        match self.protocol {
            WireProtocol::V1 => {
                stream.write_u8(b'u').await?;
                stream.write_u64(frame.len() as u64).await?;
            }
            WireProtocol::V2 => {
                stream.write_u16(V2_MESSAGE).await?;
                stream.write_u16(0).await?;
                stream.write_u32(frame.len() as u32).await?;
            }
        }
        stream.write_all(&frame).await?;
        stream.flush().await?;
        Ok(())
    }
}

fn read_binary(mut body: &[u8]) -> io::Result<Packet> {
    let flags = take::<1>(&mut body)?[0];
    if !matches!(flags, 2 | 3) {
        return Err(invalid("FRP UDP 二进制地址标记无效"));
    }
    let local = if flags & 1 != 0 {
        Some(read_address(&mut body)?)
    } else {
        None
    };
    let remote = read_address(&mut body)?;
    let size = usize::from(u16::from_be_bytes(take(&mut body)?));
    if body.len() != size || size > MAX_DATAGRAM {
        return Err(invalid("FRP UDP 二进制数据报长度无效"));
    }
    Ok(Packet {
        content: body.to_vec(),
        local,
        remote,
    })
}

fn write_binary(frame: &mut Vec<u8>, packet: &Packet) -> Result<(), Error> {
    if packet.content.len() > MAX_DATAGRAM {
        return Err(Error::FrameTooLarge(packet.content.len()));
    }
    frame.push(if packet.local.is_some() { 3 } else { 2 });
    if let Some(local) = &packet.local {
        write_address(frame, local)?;
    }
    write_address(frame, &packet.remote)?;
    frame.extend_from_slice(&(packet.content.len() as u16).to_be_bytes());
    frame.extend_from_slice(&packet.content);
    Ok(())
}

fn read_address(body: &mut &[u8]) -> io::Result<UdpAddress> {
    let ip = match take::<1>(body)?[0] {
        4 => IpAddr::V4(Ipv4Addr::from(take::<4>(body)?)),
        6 => IpAddr::V6(Ipv6Addr::from(take::<16>(body)?)),
        _ => return Err(invalid("FRP UDP 地址类型无效")),
    };
    let port = u16::from_be_bytes(take(body)?);
    let size = usize::from(take::<1>(body)?[0]);
    if ip.is_ipv4() && size != 0 {
        return Err(invalid("FRP UDP IPv4 地址含有区域标识"));
    }
    let (zone, rest) = body
        .split_at_checked(size)
        .ok_or_else(|| invalid("FRP UDP 区域标识不完整"))?;
    *body = rest;
    Ok(UdpAddress {
        ip,
        port,
        zone: std::str::from_utf8(zone).map_err(invalid)?.to_owned(),
    })
}

fn write_address(frame: &mut Vec<u8>, addr: &UdpAddress) -> io::Result<()> {
    let zone_len = u8::try_from(addr.zone.len()).map_err(invalid)?;
    match addr.ip {
        IpAddr::V4(ip) => {
            if zone_len != 0 {
                return Err(invalid("FRP UDP IPv4 地址含有区域标识"));
            }
            frame.push(4);
            frame.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            frame.push(6);
            frame.extend_from_slice(&ip.octets());
        }
    }
    frame.extend_from_slice(&addr.port.to_be_bytes());
    frame.push(zone_len);
    frame.extend_from_slice(addr.zone.as_bytes());
    Ok(())
}

fn take<const N: usize>(body: &mut &[u8]) -> io::Result<[u8; N]> {
    let (value, rest) = body
        .split_first_chunk()
        .ok_or_else(|| invalid("FRP UDP 数据报不完整"))?;
    *body = rest;
    Ok(*value)
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

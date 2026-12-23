//! 由受信任接入端点生成发往固定业务目标的 PROXY 协议头。

use crate::Kind;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    fmt::Write as FmtWrite,
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
};

pub const CAPABILITY_HEADER: &str = "x-xigexb-proxy-protocol";
pub const UDP_CAPABILITY_HEADER: &str = "x-xigexb-proxy-protocol-udp";
/// v2 的 IPv6 数据报头、签名及端口合计最多 52 字节。
pub const MAX_UDP_HEADER_LEN: usize = 52;
/// PROXY v1 头部使用固定 108 字节缓冲区，协议规范要求实际整行不超过 107 字节。
pub const MAX_TCP_HEADER_LEN: usize = 108;
const MAX_V1_LINE_LEN: usize = 107;
const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
/// 主动探测没有外部来源，使用专用标记生成 LOCAL 帧。
pub const LOCAL_PROBE: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Version {
    V1,
    V2,
}

/// 固定栈缓冲区内编码完成的头，切片只暴露实际使用的字节
pub struct Header {
    bytes: [u8; MAX_TCP_HEADER_LEN],
    len: usize,
}

impl AsRef<[u8]> for Header {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// 使用实际接入地址编码 TCP 或 UDP 的 PROXY 头
///
/// 非探测请求要求源与目的地址属于同一地址族
pub fn encode(
    version: Version,
    kind: Kind,
    source: SocketAddr,
    destination: SocketAddr,
) -> Result<Header> {
    if version == Version::V1 {
        return encode_v1(kind, source, destination);
    }
    if source == LOCAL_PROBE && destination == LOCAL_PROBE {
        return Ok(local());
    }
    let (source_ip, destination_ip) = canonical_pair(source.ip(), destination.ip());
    let mut bytes = [0; MAX_TCP_HEADER_LEN];
    let mut output = bytes.as_mut_slice();
    let protocol = match kind {
        Kind::Tcp => 0x01,
        Kind::Udp => 0x02,
    };
    output.write_all(V2_SIGNATURE)?;
    match (source_ip, destination_ip) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            output.write_all(&[0x21, 0x10 | protocol, 0, 12])?;
            output.write_all(&source.octets())?;
            output.write_all(&destination.octets())?;
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            output.write_all(&[0x21, 0x20 | protocol, 0, 36])?;
            output.write_all(&source.octets())?;
            output.write_all(&destination.octets())?;
        }
        _ => bail!("PROXY 协议要求源地址和目标地址使用同一族"),
    }
    output.write_all(&source.port().to_be_bytes())?;
    output.write_all(&destination.port().to_be_bytes())?;
    let len = MAX_TCP_HEADER_LEN - output.len();
    Ok(Header { bytes, len })
}

fn local() -> Header {
    let mut bytes = [0; MAX_TCP_HEADER_LEN];
    bytes[..V2_SIGNATURE.len()].copy_from_slice(V2_SIGNATURE);
    bytes[V2_SIGNATURE.len()] = 0x20;
    Header {
        bytes,
        len: V2_SIGNATURE.len() + 4,
    }
}

fn encode_v1(kind: Kind, source: SocketAddr, destination: SocketAddr) -> Result<Header> {
    if kind != Kind::Tcp {
        bail!("PROXY v1 仅支持 TCP")
    }
    if source.ip().is_unspecified()
        || destination.ip().is_unspecified()
        || source.port() == 0
        || destination.port() == 0
    {
        return encode_unknown();
    }
    let (source_ip, destination_ip) = canonical_pair(source.ip(), destination.ip());
    let mut line = String::with_capacity(MAX_TCP_HEADER_LEN);
    match (source_ip, destination_ip) {
        (IpAddr::V4(source_ip), IpAddr::V4(destination_ip)) => {
            write!(
                line,
                "PROXY TCP4 {source_ip} {destination_ip} {} {}\r\n",
                source.port(),
                destination.port()
            )?;
        }
        (IpAddr::V6(source_ip), IpAddr::V6(destination_ip)) => {
            write!(
                line,
                "PROXY TCP6 {source_ip} {destination_ip} {} {}\r\n",
                source.port(),
                destination.port()
            )?;
        }
        _ => bail!("PROXY v1 要求源地址和目标地址使用同一族"),
    }
    ensure_v1_length(&line)
}

fn encode_unknown() -> Result<Header> {
    ensure_v1_length("PROXY UNKNOWN\r\n")
}

fn ensure_v1_length(line: &str) -> Result<Header> {
    if line.len() > MAX_V1_LINE_LEN || !line.is_ascii() || !line.ends_with("\r\n") {
        bail!("PROXY v1 头部无效")
    }
    let mut bytes = [0; MAX_TCP_HEADER_LEN];
    bytes[..line.len()].copy_from_slice(line.as_bytes());
    Ok(Header {
        bytes,
        len: line.len(),
    })
}

fn canonical_pair(source: IpAddr, destination: IpAddr) -> (IpAddr, IpAddr) {
    let canonical = (source.to_canonical(), destination.to_canonical());
    // 双栈接入的两个映射地址统一为 IPv4。有原生 IPv6 地址时保留已匹配的 IPv6 族。
    if canonical.0.is_ipv4() == canonical.1.is_ipv4() {
        canonical
    } else {
        (source, destination)
    }
}

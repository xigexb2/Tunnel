//! 由受信任接入端点生成发往固定业务目标的 PROXY 协议头。

use crate::Kind;
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
};

pub const CAPABILITY_HEADER: &str = "x-xigexb-proxy-protocol";
pub const UDP_CAPABILITY_HEADER: &str = "x-xigexb-proxy-protocol-udp";
/// v2 的 IPv6 数据报头、签名及端口合计最多 52 字节。
pub const MAX_UDP_HEADER_LEN: usize = 52;
const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const HEADER_CAPACITY: usize = 107;
/// 主动探测没有外部来源，使用专用标记生成 UNKNOWN 或 LOCAL 帧。
pub const LOCAL_PROBE: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Version {
    V1,
    V2,
}

pub struct Header {
    bytes: [u8; HEADER_CAPACITY],
    len: usize,
}

impl AsRef<[u8]> for Header {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// 使用传输实际接入的源地址与目标地址编码。v1 仅支持 TCP，v2 支持 TCP 和 UDP。
pub fn encode(
    version: Version,
    kind: Kind,
    source: SocketAddr,
    destination: SocketAddr,
) -> Result<Header> {
    if source == LOCAL_PROBE && destination == LOCAL_PROBE {
        return Ok(local(version));
    }
    let (source_ip, destination_ip) = canonical_pair(source.ip(), destination.ip());
    let mut bytes = [0; HEADER_CAPACITY];
    let mut output = bytes.as_mut_slice();
    match version {
        Version::V1 => {
            ensure!(kind == Kind::Tcp, "PROXY v1 仅支持 TCP");
            let family = match (source_ip, destination_ip) {
                (IpAddr::V4(_), IpAddr::V4(_)) => "TCP4",
                (IpAddr::V6(_), IpAddr::V6(_)) => "TCP6",
                _ => bail!("PROXY 协议要求源地址和目标地址使用同一族"),
            };
            write!(
                output,
                "PROXY {family} {source_ip} {destination_ip} {} {}\r\n",
                source.port(),
                destination.port()
            )?;
        }
        Version::V2 => {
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
        }
    }
    let len = HEADER_CAPACITY - output.len();
    Ok(Header { bytes, len })
}

fn local(version: Version) -> Header {
    let mut bytes = [0; HEADER_CAPACITY];
    let len = match version {
        Version::V1 => {
            let unknown = b"PROXY UNKNOWN\r\n";
            bytes[..unknown.len()].copy_from_slice(unknown);
            unknown.len()
        }
        Version::V2 => {
            bytes[..V2_SIGNATURE.len()].copy_from_slice(V2_SIGNATURE);
            bytes[V2_SIGNATURE.len()] = 0x20;
            V2_SIGNATURE.len() + 4
        }
    };
    Header { bytes, len }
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

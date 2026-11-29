//! XTCP 控制连接交换探测票据和一次性 QUIC 信任锚

use std::time::Duration;
use uuid::Uuid;

pub const CAPABILITY_HEADER: &str = "x-xigexb-p2p";
/// 在访问方的直连协商连接上协商流量自报能力。
pub const TRAFFIC_HEADER: &str = "x-xigexb-p2p-traffic";
/// 用同一连接标识关联直连尝试与它的中继请求。
pub const ATTEMPT_HEADER: &str = "x-xigexb-p2p-attempt";
/// 访问方支持在提交后确认最终直连选择。
pub const PATH_SELECTION_HEADER: &str = "x-xigexb-p2p-path-selection";
pub const TRAFFIC_INTERVAL: Duration = Duration::from_secs(15);
pub const PROBE_LEN: usize = 36;
pub const TRUST_MAX: usize = 2048;
pub const NEGOTIATION_BUDGET: Duration = Duration::from_secs(3);
pub const PATH_SELECTION_TIMEOUT: Duration = Duration::from_secs(2);
pub const LEASE_SECONDS: i64 = 30;
pub const SESSION_SECONDS: i64 = 3600;

const MAGIC: &[u8; 4] = b"XP01";

pub fn probe_packet(ticket: Uuid, challenge: Uuid) -> [u8; PROBE_LEN] {
    let mut packet = [0; PROBE_LEN];
    packet[..4].copy_from_slice(MAGIC);
    packet[4..20].copy_from_slice(ticket.as_bytes());
    packet[20..].copy_from_slice(challenge.as_bytes());
    packet
}

pub fn parse_probe(packet: &[u8]) -> Option<(Uuid, Uuid)> {
    if packet.len() != PROBE_LEN || &packet[..4] != MAGIC {
        return None;
    }
    Some((
        Uuid::from_slice(&packet[4..20]).ok()?,
        Uuid::from_slice(&packet[20..]).ok()?,
    ))
}

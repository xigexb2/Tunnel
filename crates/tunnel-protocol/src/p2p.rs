//! XTCP 控制连接交换探测票据和一次性 QUIC 信任锚

use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, time::Duration};
use uuid::Uuid;

/// 为直接使用 WebSocket 控制信令的提供端声明链路限速能力。
pub const LINK_BANDWIDTH_HEADER: &str = "x-xigexb-p2p-link-bandwidth";

pub mod lease;

pub const CAPABILITY_HEADER: &str = "x-xigexb-p2p";
/// 单次 XTCP 信令支持发布附加候选地址。
pub const CANDIDATES_HEADER: &str = "x-xigexb-p2p-candidates";
pub const MANAGED_HEADER: &str = "x-xigexb-p2p-managed";
/// 在访问方的直连协商连接上协商流量自报能力。
pub const TRAFFIC_HEADER: &str = "x-xigexb-p2p-traffic";
pub const TRAFFIC_REPLAY_HEADER: &str = "x-xigexb-p2p-traffic-replay";
pub const TRAFFIC_CHECKPOINT_HEADER: &str = "x-xigexb-p2p-traffic-checkpoint";
pub const PROVIDER_AUDIT_HEADER: &str = "x-xigexb-p2p-provider-audit";
pub const PROVIDER_REPLAY_HEADER: &str = "x-xigexb-p2p-provider-replay";
pub const REUSE_HEADER: &str = "x-xigexb-p2p-reuse";
pub const PREWARM_HEADER: &str = "x-xigexb-p2p-prewarm";
pub const TRAFFIC_MAX_BYTES: u64 = 128 * 1024 * 1024 * 1024 * 1024;
/// 用同一连接标识关联直连尝试与它的中继请求。
pub const ATTEMPT_HEADER: &str = "x-xigexb-p2p-attempt";
/// 访问端因重试限额直接进入同一授权映射的中继。
pub const BACKOFF_HEADER: &str = "x-xigexb-p2p-backoff";
/// 访问方支持在提交后确认最终直连选择。
pub const PATH_SELECTION_HEADER: &str = "x-xigexb-p2p-path-selection";
pub const TRAFFIC_INTERVAL: Duration = Duration::from_secs(15);
pub const PROBE_LEN: usize = 36;
/// 单张 ML-DSA-87 DER 证书上限，预留名称与扩展编码空间
pub const TRUST_MAX: usize = 10 * 1024;
pub const NEGOTIATION_BUDGET: Duration = Duration::from_secs(3);
pub const PATH_SELECTION_TIMEOUT: Duration = Duration::from_secs(2);
pub const LEASE_SECONDS: i64 = 30;
pub const SESSION_SECONDS: i64 = 3600;

/// 访问端直接使用回落中继时上报的限额原因
#[derive(Clone, Copy, Debug)]
pub enum BackoffReason {
    Cooldown,
    RetryBudget,
}

impl BackoffReason {
    /// 返回用于协商标头和诊断的稳定代码
    pub const fn code(self) -> &'static str {
        match self {
            Self::Cooldown => "cooldown",
            Self::RetryBudget => "retry_budget",
        }
    }

    /// 只解析已定义的标头值，未知原因返回 `None`
    pub fn from_header(value: &[u8]) -> Option<Self> {
        match value {
            b"cooldown" => Some(Self::Cooldown),
            b"retry_budget" => Some(Self::RetryBudget),
            _ => None,
        }
    }
}
/// 网关签发本端证书，并在认证信令上公布对端叶证书的唯一指纹。
#[derive(Debug, Deserialize, Serialize)]
pub struct ManagedPeer {
    pub access_id: Uuid,
    pub address: SocketAddr,
    pub report: CandidateReport,
    #[serde(with = "crate::binary::byte_vec")]
    pub root: Vec<u8>,
    #[serde(with = "crate::binary::byte_vec")]
    pub certificate: Vec<u8>,
    pub peer_fingerprint: String,
    pub policy: Option<BandwidthPolicy>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reuse: bool,
    pub signed_lease: Box<lease::Offer>,
}

/// 绑定具体映射的直连限速配置
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BandwidthPolicy {
    pub mapping: String,
    pub limits: crate::bandwidth::BandwidthLimits,
}

/// 限定每端最多一条 STUN 结果与一条显式辅助地址。
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateReport {
    pub reflexive: Option<SocketAddr>,
    pub assisted: Option<SocketAddr>,
}

/// 附加地址限定为非特权端口和可跨主机解释的单播地址。
pub fn usable_alternate(address: SocketAddr) -> bool {
    if address.port() < 1024 {
        return false;
    }
    match address {
        SocketAddr::V4(socket) => {
            let ip = socket.ip();
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_broadcast()
        }
        SocketAddr::V6(socket) => {
            let ip = socket.ip();
            socket.scope_id() == 0
                && socket.flowinfo() == 0
                && ip.to_ipv4_mapped().is_none()
                && !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_unicast_link_local()
                && !ip.is_multicast()
        }
    }
}

const MAGIC: &[u8; 4] = b"XP01";

/// 编码四字节标识、探测票据和挑战值，不分配堆缓冲区
pub fn probe_packet(ticket: Uuid, challenge: Uuid) -> [u8; PROBE_LEN] {
    let mut packet = [0; PROBE_LEN];
    packet[..4].copy_from_slice(MAGIC);
    packet[4..20].copy_from_slice(ticket.as_bytes());
    packet[20..].copy_from_slice(challenge.as_bytes());
    packet
}

/// 解析固定长度探测包，调用方须核对票据、挑战与会话
pub fn parse_probe(packet: &[u8]) -> Option<(Uuid, Uuid)> {
    if packet.len() != PROBE_LEN || &packet[..4] != MAGIC {
        return None;
    }
    Some((
        Uuid::from_slice(&packet[4..20]).ok()?,
        Uuid::from_slice(&packet[20..]).ok()?,
    ))
}

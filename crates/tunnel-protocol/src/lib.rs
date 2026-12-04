#![forbid(unsafe_code)]

//! 业务控制、流量与访问者协议共享二进制编码和应用负载帧。

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use uuid::Uuid;

pub mod bandwidth;
pub mod binary;
pub mod control_auth;
pub mod device_extensions;
pub mod device_key;
pub mod device_logs;
pub mod device_profile;
pub mod frame;
pub mod http_headers;
pub mod managed_visitors;
pub mod p2p;
pub mod proxy_protocol;
pub mod relay_auth;
pub mod relay_protocol;
pub mod snapshot;
pub mod target;
mod target_endpoint;
mod validation;
pub mod visitor_auth;
pub use target_endpoint::validate_target_endpoint;
pub use validation::{validate_path, validate_target};

pub const CONTROL: &str = "/_xigexb/control";
pub const VISIT_OUTER_WS_PROTOCOL: &str = "xigexb-tunnel.visit-inner-tls.msgpack.v1";
pub const RELAY: &str = "/_xigexb/relay";
pub const CONTROL_WS_PROTOCOL: &str = "xigexb-tunnel.control.msgpack.v1";
pub const RELAY_WS_PROTOCOL: &str = "xigexb-tunnel.relay.msgpack.v1";
pub const VISITOR_WS_PROTOCOL: &str = "xigexb-tunnel.visitor.msgpack.v1";

/// WebSocket 升级时按已选路由协商对应的协议。
pub fn websocket_subprotocol(path: &str) -> &'static str {
    match path {
        CONTROL => CONTROL_WS_PROTOCOL,
        RELAY => RELAY_WS_PROTOCOL,
        _ => VISITOR_WS_PROTOCOL,
    }
}
/// 二进制设备协议的握手标头。
pub const PEER_GENERATION_HEADER: &str = "x-xigexb-binary-generation";
pub const PEER_WINDOW_HEADER: &str = "x-xigexb-binary-generations";
/// 线上协议代次独立于应用版本，由连接握手确认。
pub const PEER_GENERATION: u8 = 1;
pub const PEER_GENERATION_MIN: u8 = PEER_GENERATION;
pub const UDP_SESSION_HEADER: &str = "x-xigexb-udp-session";
pub const ROTATION_HEADER: &str = "x-xigexb-device-rotation";
/// 访问令牌仅随设备的认证入口请求发送，区别于通信口令
pub const OIDC_ACCESS_HEADER: &str = "x-xigexb-oidc-access";
pub const MAX_FRAME: usize = 70 * 1024;
pub const IO_TIMEOUT_SECS: u64 = 10;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Tcp,
    Udp,
}

impl Kind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// 私有业务种类与中继数据帧的承载类型彼此独立。
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PrivateKind {
    Stcp,
    Sudp,
    Xtcp,
}

impl PrivateKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Stcp => "stcp",
            Self::Sudp => "sudp",
            Self::Xtcp => "xtcp",
        }
    }

    pub const fn from_name(name: &str) -> Option<Self> {
        match name.as_bytes() {
            b"stcp" => Some(Self::Stcp),
            b"sudp" => Some(Self::Sudp),
            b"xtcp" => Some(Self::Xtcp),
            _ => None,
        }
    }

    pub const fn transport(self) -> Kind {
        match self {
            Self::Stcp | Self::Xtcp => Kind::Tcp,
            Self::Sudp => Kind::Udp,
        }
    }
}

/// 访问密钥由服务端生成，固定为无填充的 32 字节 Base64URL 编码。
pub fn valid_private_secret(secret: &str) -> bool {
    secret.len() == 43
        && secret
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    ControlHeartbeat,
    ConfigSnapshot {
        message: snapshot::Ack,
    },
    Renew {
        csr: String,
    },
    RenewIdentity {
        operation_id: Uuid,
        csr: String,
    },
    ControlManaged,
    DeviceLogs {
        batch_id: Uuid,
        records: Vec<device_logs::Record>,
        dropped: u32,
    },
    DeviceRuntimeApplied {
        #[serde(default, skip_serializing_if = "Uuid::is_nil")]
        session: Uuid,
        revision: String,
        applied: bool,
    },
    VisitorConfigApplied {
        grant: Uuid,
        revision: String,
        applied: bool,
    },
    VisitorListenerReserved {
        id: Uuid,
        status: managed_visitors::ListenerStatus,
    },
    VisitManaged {
        grant: Uuid,
        kind: managed_visitors::Kind,
    },
    VisitManagedSource {
        grant: Uuid,
        kind: managed_visitors::Kind,
        peer: SocketAddr,
    },
    P2pVisitManaged {
        grant: Uuid,
        #[serde(with = "binary::byte_vec")]
        trust: Vec<u8>,
    },
    Bind {
        ticket: Uuid,
    },
    BindVersioned {
        ticket: Uuid,
        revision: snapshot::WorkRevision,
    },
    P2pProvider {
        access_id: Uuid,
        #[serde(with = "binary::byte_vec")]
        trust: Vec<u8>,
    },
    P2pCertificateRequest {
        csr: String,
    },
    P2pCandidates {
        report: p2p::CandidateReport,
    },
    P2pReady,
    P2pDirectSelected,
    P2pTraffic {
        bytes_up: u64,
        bytes_down: u64,
        final_sample: bool,
    },
    P2pTrafficReplay {
        access_id: Uuid,
        sampled_at_ms: i64,
        bytes_up: u64,
        bytes_down: u64,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        checkpoint: bool,
    },
    P2pProviderReplay {
        access_id: Uuid,
        sampled_at_ms: i64,
        bytes_up: u64,
        bytes_down: u64,
        final_sample: bool,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    DeviceLogPoll,
    DeviceLogAck {
        batch_id: Uuid,
    },
    DeviceRuntimeConfig {
        config: device_extensions::Config,
    },
    VisitorConfig {
        config: managed_visitors::Config,
    },
    ReserveVisitorListener {
        reservation: managed_visitors::ListenerReservation,
    },
    ConfigSnapshot {
        message: snapshot::Command,
    },
    Certificate {
        chain: String,
        expires_at: i64,
    },
    Ready,
    ReadyDatagrams,
    Heartbeat {
        rotate: bool,
    },
    RotateIdentity {
        operation_id: Uuid,
    },
    Open {
        ticket: Uuid,
        target: SocketAddr,
        kind: Kind,
    },
    OpenProxyTcp {
        ticket: Uuid,
        target: SocketAddr,
        #[serde(deserialize_with = "proxy_protocol::deserialize_wire_version")]
        version: proxy_protocol::Version,
        source: SocketAddr,
        destination: SocketAddr,
    },
    OpenProxyUdp {
        ticket: Uuid,
        target: SocketAddr,
        source: SocketAddr,
        destination: SocketAddr,
    },
    OpenDatagrams {
        ticket: Uuid,
        target: SocketAddr,
    },
    OpenRelay {
        protocol: relay_protocol::RelayProtocol,
        work: relay_protocol::RelayWork,
    },
    OpenVersioned {
        protocol: Option<relay_protocol::RelayProtocol>,
        work: relay_protocol::RelayWork,
        revision: snapshot::WorkRevision,
    },
    ChannelBound {
        ticket: Uuid,
        revision: snapshot::WorkRevision,
    },
    OpenP2p {
        access_id: Uuid,
        target: SocketAddr,
    },
    P2pProbe {
        endpoint: SocketAddr,
        ticket: Uuid,
    },
    P2pProbeCandidates {
        endpoint: SocketAddr,
        ticket: Uuid,
    },
    P2pRequestCertificate,
    P2pManagedPeer {
        peer: p2p::ManagedPeer,
    },
    P2pCommitted {
        expires_at: i64,
    },
    P2pProviderAudit {
        expires_at: i64,
    },
    P2pProviderAuditWithReport {
        expires_at: i64,
    },
    P2pSelectDirect {
        expires_at: i64,
    },
    P2pSelectDirectWithReport {
        expires_at: i64,
    },
    P2pReportGrant {
        replay_until: Option<i64>,
    },
    P2pLease {
        expires_at: i64,
    },
    P2pSignedLease {
        lease: p2p::lease::Lease,
    },
    P2pTrafficRecorded,
    P2pTrafficReplayExpired,
    Error {
        message: String,
    },
}

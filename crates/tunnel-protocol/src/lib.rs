#![forbid(unsafe_code)]

//! 业务控制、流量与访问者协议共享二进制编码和应用负载帧。

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use uuid::Uuid;

pub mod bandwidth;
pub mod binary;
pub mod control_auth;
pub mod ddns;
pub mod device_extensions;
pub mod device_key;
pub mod device_logs;
pub mod device_profile;
pub mod device_resources;
pub mod endpoint_ingress;
pub mod endpoint_port_status;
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

/// 管理服务与设备 HTTP/3 领证入口共用的默认端口。
pub const DEFAULT_WEB_PORT: u16 = 9650;
/// 原生设备控制入口的默认端口。
pub const DEFAULT_CONTROL_PORT: u16 = 9651;
/// 工作中继的默认端口，TCP 承载流式协议，UDP 承载 QUIC。
pub const DEFAULT_RELAY_PORT: u16 = 9652;

pub const CONTROL: &str = "/_xigexb/control";
pub const VISIT_OUTER_WS_PROTOCOL: &str = "xigexb-tunnel.visit-inner-tls.msgpack.v1";
pub const RELAY: &str = "/_xigexb/relay";
pub const CONTROL_WS_PROTOCOL: &str = "xigexb-tunnel.control.msgpack.v1";
pub const RELAY_WS_PROTOCOL: &str = "xigexb-tunnel.relay.msgpack.v1";
pub const VISITOR_WS_PROTOCOL: &str = "xigexb-tunnel.visitor.msgpack.v1";

/// 根据已校验的路由选择 WebSocket 子协议，普通映射路径使用访问者协议
pub fn websocket_subprotocol(path: &str) -> &'static str {
    match path {
        CONTROL => CONTROL_WS_PROTOCOL,
        RELAY => RELAY_WS_PROTOCOL,
        _ => VISITOR_WS_PROTOCOL,
    }
}
/// 二进制设备协议的握手标头。
pub const PEER_GENERATION_HEADER: &str = "x-xigexb-binary-generation";
/// 线上协议代次独立于应用版本，由连接握手确认。
pub const PEER_GENERATION: u8 = 1;
pub const UDP_SESSION_HEADER: &str = "x-xigexb-udp-session";
pub const ROTATION_HEADER: &str = "x-xigexb-device-rotation";
/// 访问令牌仅随设备的认证入口请求发送，区别于通信口令
pub const OIDC_ACCESS_HEADER: &str = "x-xigexb-oidc-access";
/// 控制消息及外层协议帧共用的字节上限
pub const MAX_FRAME: usize = 70 * 1024;
/// 协议读写使用的默认超时，单位为秒
pub const IO_TIMEOUT_SECS: u64 = 10;

/// 数据面承载类型，用于选择字节流或数据报
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Tcp,
    Udp,
}

impl Kind {
    /// 返回与线上枚举编码一致的固定名称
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

    /// 仅识别协议规定的小写模式名称，未知名称返回 `None`
    pub const fn from_name(name: &str) -> Option<Self> {
        match name.as_bytes() {
            b"stcp" => Some(Self::Stcp),
            b"sudp" => Some(Self::Sudp),
            b"xtcp" => Some(Self::Xtcp),
            _ => None,
        }
    }

    /// 返回访问端对业务提供的承载类型，XTCP 对业务提供 TCP 字节流
    pub const fn transport(self) -> Kind {
        match self {
            Self::Stcp | Self::Xtcp => Kind::Tcp,
            Self::Sudp => Kind::Udp,
        }
    }
}

/// 检查 32 字节访问密钥对应的 Base64URL 长度与字符集，身份认证由调用方完成
pub fn valid_private_secret(secret: &str) -> bool {
    secret.len() == 43
        && secret
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// 客户端发往网关的信令，路由角色、消息阶段与权限由连接处理程序验证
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
    /// 以操作编号绑定续签申请，重试须提交该操作的同一候选公钥
    RenewIdentity {
        operation_id: Uuid,
        csr: String,
    },
    /// 请求开启托管控制会话，服务端可在此确认候选设备证书
    ControlManaged,
    DeviceLogs {
        batch_id: Uuid,
        records: Vec<device_logs::Record>,
        dropped: u32,
    },
    /// 已认证控制连接的资源快照，设备归属和接收时间由网关确定。
    DeviceResources {
        report: device_resources::Report,
    },
    EndpointIngressApplied {
        applied: endpoint_ingress::Applied,
    },
    /// Endpoint 在认证控制连接上报本地端口协议状态。
    EndpointPortStatus {
        report: endpoint_port_status::Report,
    },
    DeviceRuntimeApplied {
        session: Uuid,
        revision: String,
        applied: bool,
    },
    /// 客户端通过已认证控制连接上报公网地址探测结果。
    DdnsObservation {
        task_id: Uuid,
        observed_address: String,
        family: ddns::AddressFamily,
        observed_at: i64,
        sequence: u64,
        config_revision: i64,
    },
    /// 客户端完成自助 DNS 更新后的受控回执，不携带服务商错误详情。
    DdnsClientUpdateResult {
        task_id: Uuid,
        address: String,
        family: ddns::AddressFamily,
        record_id: Option<String>,
        success: bool,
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
    /// 访问者报告本地业务连接的来源地址，转发该地址须受映射策略允许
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
    /// 使用单次工作票据绑定明确的配置修订和设备会话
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
    /// 补报访问端样本，采样时间使用 Unix 毫秒
    P2pTrafficReplay {
        access_id: Uuid,
        sampled_at_ms: i64,
        bytes_up: u64,
        bytes_down: u64,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        checkpoint: bool,
    },
    /// 补报提供端的样本或最终快照，采样时间使用 Unix 毫秒
    P2pProviderReplay {
        access_id: Uuid,
        sampled_at_ms: i64,
        bytes_up: u64,
        bytes_down: u64,
        final_sample: bool,
    },
    /// 确认本条已认证直连的提供端已应用链路限速。
    P2pLinkBandwidthApplied {
        sequence: u64,
    },
}

/// 网关下发的控制结果、工作票据和会话状态通知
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
    EndpointIngressConfig {
        config: endpoint_ingress::Config,
    },
    ConfigSnapshot {
        message: snapshot::Command,
    },
    /// 返回已签发的 PEM 证书链与 Unix 秒到期时间，由设备验证后保存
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
    /// 确认票据与配置修订的工作流绑定，可开始业务数据传输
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
    /// 告知直连授权的初始到期时间，单位为 Unix 秒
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
    P2pSignedLease {
        lease: p2p::lease::Lease,
    },
    /// 设置当前直连 QUIC 链路的双向总限速，空值恢复继承策略。
    P2pLinkBandwidth {
        sequence: u64,
        limits: bandwidth::DeviceBandwidthLimits,
    },
    P2pTrafficRecorded,
    P2pTrafficReplayExpired,
    Error {
        message: String,
    },
}

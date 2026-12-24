//! TCP/TLS 和 WS 内层 TLS 的设备控制握手

use crate::device_profile::DeviceProfile;
use serde::{Deserialize, Serialize};

pub const OUTER_WS_PROTOCOL: &str = "xigexb-tunnel.control-inner-tls.msgpack.v1";
pub const TLS_ALPN: &[u8] = b"xigexb-control/msgpack/1";
pub const POLICY_TLS_ALPN: &[u8] = b"xigexb-control/msgpack/policy/1";
pub const REVISION_TLS_ALPN: &[u8] = b"xigexb-control/msgpack/revision/1";
pub const MANAGED_P2P_TLS_ALPN: &[u8] = b"xigexb-control/msgpack/p2p/1";
pub const DEVICE_LOG_TLS_ALPN: &[u8] = b"xigexb-control/msgpack/logs/1";
pub const MAPPING_ASSIGNMENT_TLS_ALPN: &[u8] = b"xigexb-control/msgpack/map/1";
pub const XTCP_RETRY_TLS_ALPN: &[u8] = b"xigexb-control/msgpack/xtcp-retry/1";
pub const LIVENESS_TLS_ALPN: &[u8] = b"xigexb-control/msgpack/liveness/1";
/// 在控制 TLS 握手中声明客户端能够接收 DDNS 扩展配置。
///
/// 该能力独立于协议代次，旧客户端不会发送此 ALPN，网关因此不会向其
/// 下发新增的 `DeviceRuntimeConfig.ddns` 字段。
pub const DDNS_TLS_ALPN: &[u8] = b"xigexb-control/msgpack/ddns/1";
/// 在控制 TLS 握手中声明客户端能够接收 PROXY Protocol v1 工作命令。
pub const PROXY_V1_TLS_ALPN: &[u8] = b"xigexb-control/msgpack/proxy-v1/1";
/// 同时声明 DDNS 与 PROXY Protocol v1 的托管控制能力。
pub const DDNS_PROXY_V1_TLS_ALPN: &[u8] = b"xigexb-control/msgpack/ddns-proxy-v1/1";
/// 在兼容代次内协商访问者监听和业务请求头扩展。
pub const EXTENSIONS_TLS_ALPN: &[u8] = b"xigexb-control/msgpack/extensions/1";
/// 在同一代次内继承扩展能力，仅双方明确协商后才允许主动上报设备资源。
pub const RESOURCES_TLS_ALPN: &[u8] = b"xigexb-control/msgpack/resources/1";
pub const RESOURCES_HEADER: &str = "x-xigexb-device-resources";
/// 为单次直连控制信令协商链路限速及确认能力。
pub const P2P_LINK_TLS_ALPN: &[u8] = b"xigexb-control/msgpack/p2p-link/1";
pub const HEARTBEAT_HEADER: &str = "x-xigexb-control-heartbeat-secs";
pub const TARGET_HEADERS_HEADER: &str = "x-xigexb-target-headers";
/// WSS 控制入口使用的 DDNS 能力标头。
pub const DDNS_CAPABILITY_HEADER: &str = "x-xigexb-device-ddns";
/// WSS 控制入口使用的 PROXY Protocol v1 能力标头。
pub const PROXY_V1_CAPABILITY_HEADER: &str = "x-xigexb-proxy-v1";
pub const HEARTBEAT_DEFAULT_SECS: u16 = 10;
pub const HEARTBEAT_MAX_SECS: u16 = 300;
pub const HEARTBEAT_MISSES_PER_CYCLE: u64 = 6;
pub const HEARTBEAT_OFFLINE_CYCLES: u64 = 2;

/// 由已协商的心跳间隔计算离线判定窗口，输入和输出均使用秒
pub fn heartbeat_timeout_secs(interval_secs: u16) -> u64 {
    u64::from(interval_secs) * HEARTBEAT_MISSES_PER_CYCLE * HEARTBEAT_OFFLINE_CYCLES
}

/// 仅接受 1 至 300 秒的控制连接心跳间隔
pub fn valid_heartbeat_secs(value: u16) -> bool {
    (1..=HEARTBEAT_MAX_SECS).contains(&value)
}

/// 能力用于选择已认证设备支持的控制命令
#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Capabilities {
    pub udp_session: bool,
    pub proxy_protocol: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub proxy_udp: bool,
    pub p2p: bool,
    pub p2p_candidates: bool,
    pub rotation: bool,
    pub config_snapshot: bool,
    pub relay_protocols: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_compression: Option<bool>,
    /// 客户端声明的心跳间隔，单位为秒
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heartbeat_secs: Option<u16>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// 双向 TLS 完成后发送通信口令和可选的设备 OIDC 标头
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub generation: u8,
    pub authorization: String,
    pub oidc_access: Option<String>,
    pub capabilities: Capabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<DeviceProfile>,
}

/// 网关确认通信口令与协议代次后接收控制请求
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    pub generation: u8,
    /// 网关确认的心跳间隔，单位为秒
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_secs: Option<u16>,
}

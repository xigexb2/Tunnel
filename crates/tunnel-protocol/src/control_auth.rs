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
/// 在兼容代次内协商访问者监听和业务请求头扩展。
pub const EXTENSIONS_TLS_ALPN: &[u8] = b"xigexb-control/msgpack/extensions/1";
pub const HEARTBEAT_HEADER: &str = "x-xigexb-control-heartbeat-secs";
pub const TARGET_HEADERS_HEADER: &str = "x-xigexb-target-headers";
pub const HEARTBEAT_DEFAULT_SECS: u16 = 10;
pub const HEARTBEAT_MAX_SECS: u16 = 300;
pub const HEARTBEAT_MISSES_PER_CYCLE: u64 = 6;
pub const HEARTBEAT_OFFLINE_CYCLES: u64 = 2;

pub fn heartbeat_timeout_secs(interval_secs: u16) -> u64 {
    u64::from(interval_secs) * HEARTBEAT_MISSES_PER_CYCLE * HEARTBEAT_OFFLINE_CYCLES
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_secs: Option<u16>,
}

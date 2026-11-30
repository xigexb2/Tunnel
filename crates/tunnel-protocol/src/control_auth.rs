//! TCP/TLS 和 WS 内层 TLS 的设备控制握手

use serde::{Deserialize, Serialize};

pub const OUTER_WS_PROTOCOL: &str = "xigexb-tunnel.control-inner-tls.v1";
pub const TLS_ALPN: &[u8] = b"xigexb-control/native/1";
pub const POLICY_TLS_ALPN: &[u8] = b"xigexb-control/native/policy/1";

/// 能力用于选择已认证设备支持的控制命令
#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Capabilities {
    pub udp_session: bool,
    pub proxy_protocol: bool,
    pub p2p: bool,
    pub p2p_candidates: bool,
    pub rotation: bool,
    pub config_snapshot: bool,
    pub relay_protocols: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_compression: Option<bool>,
}

/// 双向 TLS 完成后发送通信口令和可选的设备 OIDC 标头
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub generation: u8,
    pub authorization: String,
    pub oidc_access: Option<String>,
    pub capabilities: Capabilities,
}

/// 网关确认通信口令与协议代次后接收控制请求
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    pub generation: u8,
}

//! TCP/TLS 和 WS 内层 TLS 的工作中继握手

use serde::{Deserialize, Serialize};

pub const OUTER_WS_PROTOCOL: &str = "xigexb-tunnel.relay-inner-tls.msgpack.v1";
pub const TLS_ALPN: &[u8] = b"xigexb-relay/msgpack/1";
pub const FEATURES_HEADER: &str = "x-xigexb-work-features";

/// 工作中继只协商双方明确确认的功能。
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RelayFeatures {
    pub multiplex: bool,
    pub compression: bool,
}

impl RelayFeatures {
    /// 未启用任何可选功能时省略整个功能字段
    pub fn is_empty(&self) -> bool {
        !self.multiplex && !self.compression
    }
}

/// TLS 完成后才发送本消息，通信口令保留 Bearer 格式
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub generation: u8,
    pub authorization: String,
    #[serde(default, skip_serializing_if = "RelayFeatures::is_empty")]
    pub features: RelayFeatures,
}

/// 认证成功后才接收单次工作票据
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    pub generation: u8,
    #[serde(default, skip_serializing_if = "RelayFeatures::is_empty")]
    pub features: RelayFeatures,
}

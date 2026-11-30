//! TCP/TLS 和 WS 内层 TLS 的工作中继握手

use serde::{Deserialize, Serialize};

pub const OUTER_WS_PROTOCOL: &str = "xigexb-tunnel.inner-tls.v1";
pub const TLS_ALPN: &[u8] = b"xigexb-relay/native/1";

/// TLS 完成后才发送本消息，通信口令保留 Bearer 格式
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub generation: u8,
    pub authorization: String,
}

/// 认证成功后才接收单次工作票据
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    pub generation: u8,
}

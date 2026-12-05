//! TCP/TLS 和 QUIC 访问者入口的传输认证与能力协商。

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const TLS_ALPN: &[u8] = b"xigexb-visitor/msgpack/1";

/// 访问端在双向 TLS 完成后声明映射路径和所需能力。
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub generation: u8,
    pub path: String,
    /// 传输层口令，使用 Bearer 格式
    pub authorization: String,
    /// 部署启用设备 OIDC 时随认证请求发送的访问令牌
    pub oidc_access: Option<String>,
    pub udp_session: bool,
    pub p2p_traffic: bool,
    pub p2p_prewarm: bool,
    /// 关联当前 XTCP 直连尝试与同一映射的回落中继请求
    pub p2p_attempt: Option<Uuid>,
    pub p2p_backoff: Option<String>,
}

/// 网关确认传输认证和 XTCP 能力。
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    pub generation: u8,
    pub p2p_traffic: bool,
    pub p2p_prewarm: bool,
}

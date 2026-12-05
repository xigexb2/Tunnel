//! 映射与连接限速按业务字节配置，入向和出向各自独立

use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;

/// 速率使用字节每秒，桶容量限制单次突发的业务字节。
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ByteRate {
    pub bytes_per_second: NonZeroU64,
    pub burst_bytes: NonZeroU64,
}

/// 入向从公网访问端到目标服务，出向从目标服务到公网访问端
///
/// 每项独立生效，缺省项由调用方按设备默认值或无限额规则处理
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct BandwidthLimits {
    pub ingress: Option<ByteRate>,
    pub egress: Option<ByteRate>,
    /// 每条 TCP 连接或每个 UDP 会话的独立入向额度
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_ingress: Option<ByteRate>,
    /// 每条 TCP 连接或每个 UDP 会话的独立出向额度
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_egress: Option<ByteRate>,
}

/// 每个提供设备凭据的默认逐连接限额
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeviceBandwidthLimits {
    pub ingress: Option<ByteRate>,
    pub egress: Option<ByteRate>,
}

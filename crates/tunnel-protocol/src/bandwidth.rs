//! 映射限速按业务字节配置，入向和出向可独立选择是否限速。

use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;

/// 速率使用字节每秒，桶容量限制单次突发的业务字节。
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ByteRate {
    pub bytes_per_second: NonZeroU64,
    pub burst_bytes: NonZeroU64,
}

/// 入向从公网访问端到目标服务，出向从目标服务到公网访问端。
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct BandwidthLimits {
    pub ingress: Option<ByteRate>,
    pub egress: Option<ByteRate>,
}

//! 设备日志只传输有限的运行事件，不携带本地路径、凭据或业务负载。

use serde::{Deserialize, Serialize};

pub const CAPABILITY_HEADER: &str = "x-xigexb-device-logs";
/// 一批最多携带的结构化日志记录数
pub const MAX_BATCH: usize = 32;

/// 设备允许上报的事件类别，不接收设备提供的自由文本
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    ControlConnected,
    ControlDisconnected,
    RuntimeApplied,
    RuntimeApplyFailed,
    VisitorConfigRejected,
    IdentityRotated,
    IdentityRotationFailed,
    WorkRelayFailed,
    WorkTargetUnavailable,
}

impl Event {
    /// 返回供服务端索引和筛选的固定事件编码
    pub fn code(self) -> &'static str {
        match self {
            Self::ControlConnected => "control_connected",
            Self::ControlDisconnected => "control_disconnected",
            Self::RuntimeApplied => "runtime_applied",
            Self::RuntimeApplyFailed => "runtime_apply_failed",
            Self::VisitorConfigRejected => "visitor_config_rejected",
            Self::IdentityRotated => "identity_rotated",
            Self::IdentityRotationFailed => "identity_rotation_failed",
            Self::WorkRelayFailed => "work_relay_failed",
            Self::WorkTargetUnavailable => "work_target_unavailable",
        }
    }

    /// 由事件种类决定记录级别，设备不能在载荷中自定义级别
    pub fn level(self) -> &'static str {
        match self {
            Self::ControlConnected | Self::RuntimeApplied | Self::IdentityRotated => "info",
            _ => "warn",
        }
    }
}

/// 单次事件及设备记录的发生时间
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// 按设备本地时钟记录的 Unix 秒
    pub occurred_at: i64,
    pub event: Event,
}

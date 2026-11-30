//! 设备日志只传输有限的运行事件，不携带本地路径、凭据或业务负载。

use serde::{Deserialize, Serialize};

pub const CAPABILITY_HEADER: &str = "x-xigexb-device-logs";
pub const MAX_BATCH: usize = 32;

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

    pub fn level(self) -> &'static str {
        match self {
            Self::ControlConnected | Self::RuntimeApplied | Self::IdentityRotated => "info",
            _ => "warn",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub occurred_at: i64,
    pub event: Event,
}

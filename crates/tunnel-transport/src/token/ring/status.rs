//! 通信口令对管理端公开的运行状态。

use super::Gate;
use serde::Serialize;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

#[derive(Clone)]
pub struct TransportTokenStatus(pub(super) Arc<Gate>);

#[derive(Serialize)]
pub struct TransportTokenSnapshot {
    mode: Mode,
    revision: Option<String>,
    loaded_at: i64,
    previous_expires_at: Option<i64>,
    previous_state: PreviousState,
    reload_state: ReloadState,
    previous_accepted: u64,
    previous_expired_rejected: u64,
    other_rejected: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Fixed,
    Ring,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum PreviousState {
    Absent,
    Accepting,
    Expired,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ReloadState {
    Loaded,
    Invalid,
    Unreadable,
}

#[derive(Default)]
pub(super) struct Counters {
    pub(super) previous_accepted: AtomicU64,
    pub(super) previous_expired_rejected: AtomicU64,
    pub(super) other_rejected: AtomicU64,
}

impl TransportTokenStatus {
    /// 返回供材料任务协调使用的版本和旧口令截止时间。
    pub fn generation(&self) -> (u64, Option<i64>, bool) {
        let current = self.0.current.borrow();
        let previous = current.credentials.previous.as_ref();
        (
            current.credentials.revision,
            previous.map(|value| value.expires_at),
            previous.is_some_and(|value| value.is_current()),
        )
    }

    pub fn snapshot(&self) -> TransportTokenSnapshot {
        let current = self.0.current.borrow();
        let counters = &self.0.counters;
        let (mode, revision) = if current.credentials.revision > 0 {
            // 十进制字符串保留浏览器无法用数字精确表示的大版本号。
            (Mode::Ring, Some(current.credentials.revision.to_string()))
        } else {
            (Mode::Fixed, None)
        };
        let previous = current.credentials.previous.as_ref();
        let previous_state = match previous {
            Some(value) if value.is_current() => PreviousState::Accepting,
            Some(_) => PreviousState::Expired,
            None => PreviousState::Absent,
        };
        TransportTokenSnapshot {
            mode,
            revision,
            loaded_at: current.loaded_at,
            previous_expires_at: previous.map(|value| value.expires_at),
            previous_state,
            reload_state: current.reload_state,
            previous_accepted: counters.previous_accepted.load(Ordering::Relaxed),
            previous_expired_rejected: counters.previous_expired_rejected.load(Ordering::Relaxed),
            other_rejected: counters.other_rejected.load(Ordering::Relaxed),
        }
    }
}

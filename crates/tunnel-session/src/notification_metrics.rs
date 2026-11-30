//! 实际业务工作连接的网关级采样计数，不持有租户或目标数据。

use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub struct NotificationMetrics {
    ready: AtomicU64,
    target_failed: AtomicU64,
    relay_failed: AtomicU64,
}

#[derive(Clone, Copy)]
pub enum WorkOutcome {
    Ready,
    TargetFailed,
    RelayFailed,
}

#[derive(Clone, Copy)]
pub struct WorkCounters {
    pub ready: u64,
    pub target_failed: u64,
    pub relay_failed: u64,
}

impl NotificationMetrics {
    pub fn record(&self, outcome: WorkOutcome) {
        let counter = match outcome {
            WorkOutcome::Ready => &self.ready,
            WorkOutcome::TargetFailed => &self.target_failed,
            WorkOutcome::RelayFailed => &self.relay_failed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn work(&self) -> WorkCounters {
        WorkCounters {
            ready: self.ready.load(Ordering::Relaxed),
            target_failed: self.target_failed.load(Ordering::Relaxed),
            relay_failed: self.relay_failed.load(Ordering::Relaxed),
        }
    }
}

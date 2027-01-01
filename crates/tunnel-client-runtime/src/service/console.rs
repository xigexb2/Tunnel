//! 客户端控制及工作通道的业务审计统计。
//! 创建于 2026-12-29T18:16:00+08:00，版本 0.0.9，用户 xigexb。

use crate::audit;
use tunnel_protocol::device_logs::Event;

/// 同一控制会话的收发统计随会话结束释放，复用事件循环，不建立采样任务。
#[derive(Default)]
pub(crate) struct Traffic {
    received: u64,
    sent: u64,
    work: u64,
    busy: u64,
}

impl Traffic {
    pub(crate) fn sent(&mut self) {
        self.sent = self.sent.saturating_add(1);
    }

    pub(crate) fn received(&mut self) {
        self.received = self.received.saturating_add(1);
    }

    pub(crate) fn dispatched(&mut self) {
        self.work = self.work.saturating_add(1);
        if self.work == 1 {
            audit::started(
                "client",
                "control",
                "business.dispatch",
                "first_work_request=true",
            );
        }
    }

    pub(crate) fn busy(&mut self) {
        self.busy = self.busy.saturating_add(1);
        if self.busy.is_power_of_two() {
            audit::failure(
                "client",
                "control",
                "business.dispatch",
                "rejected",
                &format!("reason=concurrency_limit count={}", self.busy),
            );
        }
    }
}

/// 高频工作失败按进程累计次数在二次幂处输出，设备事件本身仍逐条归档。
pub(crate) fn device_event(event: Event) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static RELAY: AtomicU64 = AtomicU64::new(0);
    static TARGET: AtomicU64 = AtomicU64::new(0);
    match event {
        Event::ControlConnected | Event::IdentityRotationFailed => {}
        Event::ControlDisconnected => audit::failure(
            "client",
            "control",
            "control.session",
            "disconnected",
            "reason=connection_closed",
        ),
        Event::RuntimeApplied => {
            audit::success(
                "client",
                "control",
                "device_runtime.apply",
                "event=archived",
            );
        }
        Event::RuntimeApplyFailed => {
            audit::failure(
                "client",
                "control",
                "device_runtime.apply",
                "failure",
                "event=archived",
            );
        }
        Event::VisitorConfigRejected => {
            audit::failure(
                "client",
                "control",
                "visitor.configure",
                "rejected",
                "event=archived",
            );
        }
        Event::IdentityRotated => {
            audit::success("client", "control", "identity.rotate", "event=archived");
        }
        Event::WorkRelayFailed | Event::WorkTargetUnavailable => {
            let relay = matches!(event, Event::WorkRelayFailed);
            let counter = if relay { &RELAY } else { &TARGET };
            let count = counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            if count.is_power_of_two() {
                if relay {
                    audit::failure(
                        "client",
                        "control",
                        "business.forward",
                        "failure",
                        &format!("reason=relay_unavailable count={count}"),
                    );
                } else {
                    audit::failure(
                        "client",
                        "control",
                        "business.forward",
                        "failure",
                        &format!("reason=target_unavailable count={count}"),
                    );
                }
            }
        }
    }
}

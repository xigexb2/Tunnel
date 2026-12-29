//! 客户端控制及工作通道的进程内控制台诊断，不归档、不新增上报。
//! 创建于 2026-12-29T18:16:00+08:00，版本 0.0.9，用户 xigexb。

use std::time::{Duration, Instant};
use tunnel_protocol::device_logs::Event;

/// 同一控制会话的收发统计随会话结束释放，复用事件循环，不建立采样任务。
#[derive(Default)]
pub(crate) struct Traffic {
    last: Option<Instant>,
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
        if self
            .last
            .is_none_or(|time| time.elapsed() >= Duration::from_secs(30))
        {
            self.last = Some(Instant::now());
            tracing::info!(target: "tunnel_console::client", runtime_event = "console.step",
                code = "heartbeat", count = self.received, sent = self.sent, work = self.work,
                "控制会话累计收到网关心跳、发送主动心跳及调度工作连接");
        }
    }

    pub(crate) fn dispatched(&mut self) {
        self.work = self.work.saturating_add(1);
        if self.work == 1 {
            tracing::info!(target: "tunnel_console::client", runtime_event = "console.step",
                code = "dispatch", "控制会话收到首个工作连接任务");
        }
    }

    pub(crate) fn busy(&mut self) {
        self.busy = self.busy.saturating_add(1);
        if self.busy.is_power_of_two() {
            tracing::warn!(target: "tunnel_console::client", runtime_event = "console.step",
                code = "busy", count = self.busy, "工作连接并发已达上限，累计跳过任务");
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
        Event::ControlDisconnected => {
            tracing::warn!(target: "tunnel_console::client", runtime_event = "console.step",
            code = event.code(), "控制连接已断开或建立失败，正在检查设备身份")
        }
        Event::RuntimeApplied => {
            tracing::info!(target: "tunnel_console::client", runtime_event = "console.step",
            code = event.code(), "已应用网关下发的运行配置")
        }
        Event::RuntimeApplyFailed => {
            tracing::warn!(target: "tunnel_console::client", runtime_event = "console.step",
            code = event.code(), "网关下发的运行配置应用失败")
        }
        Event::VisitorConfigRejected => {
            tracing::warn!(target: "tunnel_console::client", runtime_event = "console.step",
            code = event.code(), "访问端配置应用失败")
        }
        Event::IdentityRotated => {
            tracing::info!(target: "tunnel_console::client", runtime_event = "console.step",
            code = event.code(), "设备身份已更新，将重新认证控制连接")
        }
        Event::WorkRelayFailed | Event::WorkTargetUnavailable => {
            let relay = matches!(event, Event::WorkRelayFailed);
            let counter = if relay { &RELAY } else { &TARGET };
            let count = counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            if count.is_power_of_two() {
                if relay {
                    tracing::warn!(target: "tunnel_console::client", runtime_event = "console.step",
                        code = event.code(), count, "工作中继连接失败");
                } else {
                    tracing::warn!(target: "tunnel_console::client", runtime_event = "console.step",
                        code = event.code(), count, "工作连接无法访问目标");
                }
            }
        }
    }
}

//! 按物理中继连接统计工作流、实际双向吞吐与持续写阻塞。
//!
//! 创建时间：2026-12-30T12:50:18+08:00
//! 版本：0.0.9
//! 作者：xigexb

use std::{
    io,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    task::Poll,
    time::Duration,
};
use tokio::{
    sync::Notify,
    time::{Instant, sleep},
};

/// 只检查最近四个已结束的窗口，当前窗口另占一格。
const WINDOW_MS: u64 = 125;
/// 单格达到半秒的目标流量后即可停止累加，限制高吞吐时的原子写竞争。
const TARGET_BYTES: u64 = 512 * 1024;
/// 每格至少有一半目标速率，避免孤立突发拉高整段均值。
const MIN_WINDOW_BYTES: u64 = TARGET_BYTES / 8;
/// 低 20 位保存字节计数，高位保存单调时间窗口序号。
const COUNT_BITS: u32 = 20;
/// 持续无法写入超过该时限时，让新业务优先绕开阻塞的连接。
pub(super) const BLOCKED: Duration = Duration::from_millis(150);

/// 成功读写只更新原子计数，流生命周期与阻塞集合在短临界区内同步。
pub(in crate::relay_transport) struct Load {
    epoch: Instant,
    windows: [AtomicU64; 5],
    state: Mutex<State>,
    idle: Notify,
}

struct State {
    active: usize,
    idle_since: Instant,
    // 每个未就绪写操作只登记一次，数量受并发流数限制。
    blocked: Vec<Instant>,
}

/// 每条流独占一个租约，打开失败、取消或结束时一并注销。
pub(in crate::relay_transport) struct Lease {
    load: Arc<Load>,
    blocked: Option<Instant>,
}

impl Default for Load {
    /// 新连接没有工作流，从创建时开始计算空闲时间。
    fn default() -> Self {
        let now = Instant::now();
        Self {
            epoch: now,
            windows: Default::default(),
            idle: Notify::new(),
            state: Mutex::new(State {
                active: 0,
                idle_since: now,
                blocked: Vec::new(),
            }),
        }
    }
}

impl Load {
    /// 仅在本模块内短暂持有状态锁，不调用外部代码或跨越异步等待。
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 在分配工作流时占用名额，后续拨号与打开期间也计入当前负载。
    pub(in crate::relay_transport) fn acquire(self: &Arc<Self>) -> Lease {
        self.state().active += 1;
        Lease {
            load: Arc::clone(self),
            blocked: None,
        }
    }

    /// 返回仍持有该连接的工作流数。
    pub(in crate::relay_transport) fn active(&self) -> usize {
        self.state().active
    }

    /// 有租约时禁止按空闲连接回收，最后一个租约释放后重新计时。
    pub(in crate::relay_transport) fn idle_for(&self) -> Duration {
        let state = self.state();
        if state.active == 0 {
            state.idle_since.elapsed()
        } else {
            Duration::ZERO
        }
    }

    /// 连续空闲达到指定时长后返回，调用方须持有分配锁复查连接代次与空闲状态。
    pub(in crate::relay_transport) async fn wait_idle(&self, idle: Duration) {
        loop {
            // 先创建通知再检查状态，最后一个租约在检查与等待之间退出也能收到通知。
            let released = self.idle.notified();
            let remaining = {
                let state = self.state();
                (state.active == 0).then(|| idle.saturating_sub(state.idle_since.elapsed()))
            };
            match remaining {
                None => released.await,
                Some(duration) if duration.is_zero() => return,
                // 期间若又借出并归还，醒来后按新的空闲起点重新计算。
                Some(duration) => sleep(duration).await,
            }
        }
    }

    /// 以连接创建时间为原点，使用单调时钟消除系统校时影响。
    fn window(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64 / WINDOW_MS
    }

    /// 同一原子值同时发布窗口编号和计数，不允许延迟的旧采样覆盖新窗口。
    fn record(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let window = self.window();
        let slot = &self.windows[(window % 5) as usize];
        let _ = slot.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            let previous = value >> COUNT_BITS;
            if previous > window {
                return None;
            }
            let count = if previous == window {
                value & ((1 << COUNT_BITS) - 1)
            } else {
                0
            };
            if count >= TARGET_BYTES {
                return None;
            }
            let next = count.saturating_add(bytes as u64).min(TARGET_BYTES);
            Some((window << COUNT_BITS) | next)
        });
    }

    /// 流量须连续半秒达到双向合计每秒 1 MiB，或单个写操作持续阻塞。
    pub(in crate::relay_transport) fn pressure(&self) -> bool {
        let state = self.state();
        if state.active == 0 {
            return false;
        }
        let now = Instant::now();
        if state
            .blocked
            .iter()
            .any(|&start| now.duration_since(start) >= BLOCKED)
        {
            return true;
        }
        let window = self.window();
        if window < 4 {
            return false;
        }
        let mut total = 0;
        for index in window - 4..window {
            let value = self.windows[(index % 5) as usize].load(Ordering::Relaxed);
            let count = value & ((1 << COUNT_BITS) - 1);
            // 时间戳不连续表示该窗口无流量或已过期。
            if value >> COUNT_BITS != index || count < MIN_WINDOW_BYTES {
                return false;
            }
            total += count;
        }
        total >= TARGET_BYTES
    }
}

impl Lease {
    pub(super) fn belongs_to(&self, load: &Arc<Load>) -> bool {
        Arc::ptr_eq(&self.load, load)
    }

    /// 只传入本次读取实际增加的字节数。
    pub(in crate::relay_transport) fn read(&self, bytes: usize) {
        self.load.record(bytes);
    }

    /// 记录写入结果。重复轮询未就绪的写操作时保留首次阻塞时间。
    pub(in crate::relay_transport) fn write(&mut self, result: &Poll<io::Result<usize>>) {
        match result {
            Poll::Pending if self.blocked.is_none() => {
                let start = Instant::now();
                self.load.state().blocked.push(start);
                self.blocked = Some(start);
            }
            Poll::Pending => {}
            Poll::Ready(outcome) => {
                if let Some(start) = self.blocked.take() {
                    self.load.state().unblock(start);
                }
                if let Ok(bytes) = outcome {
                    self.load.record(*bytes);
                }
            }
        }
    }
}

impl State {
    /// 相同时间戳对应等价的阻塞记录，每个租约只移除其中一项。
    fn unblock(&mut self, start: Instant) {
        if let Some(index) = self.blocked.iter().position(|&time| time == start) {
            self.blocked.swap_remove(index);
        }
    }
}

impl Drop for Lease {
    /// 无活跃流时清除历史吞吐，防止下一批零星业务因旧流量扩容。
    fn drop(&mut self) {
        let mut state = self.load.state();
        if let Some(start) = self.blocked {
            state.unblock(start);
        }
        state.active -= 1;
        if state.active == 0 {
            state.idle_since = Instant::now();
            for slot in &self.load.windows {
                slot.store(0, Ordering::Relaxed);
            }
            drop(state);
            self.load.idle.notify_waiters();
        }
    }
}

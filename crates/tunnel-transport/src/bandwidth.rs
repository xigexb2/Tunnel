//! 基于单调时钟的双向业务字节预算，供同一限速范围内的连接共享。

use std::{
    error::Error,
    fmt::{self, Display, Formatter},
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Mutex as AsyncMutex, watch},
    time::{Instant, sleep},
};
pub use tunnel_protocol::bandwidth::{BandwidthLimits, ByteRate};

const NANOS_PER_SECOND: u128 = 1_000_000_000;
const MAX_SLEEP: Duration = Duration::from_secs(3_600);

/// 在同一实例上发布新配置，让已持有预算的连接在下次申请时获得新规则。
pub struct BandwidthLimiter {
    pub ingress: ByteBucket,
    pub egress: ByteBucket,
}

impl BandwidthLimiter {
    pub fn new(limits: BandwidthLimits) -> Self {
        Self {
            ingress: ByteBucket::new(limits.ingress),
            egress: ByteBucket::new(limits.egress),
        }
    }

    pub fn replace(&self, limits: BandwidthLimits) {
        self.ingress.replace(limits.ingress);
        self.egress.replace(limits.egress);
    }

    pub fn limits(&self) -> BandwidthLimits {
        BandwidthLimits {
            ingress: self.ingress.state().as_ref().map(|state| state.rate),
            egress: self.egress.state().as_ref().map(|state| state.rate),
        }
    }
}

impl Default for BandwidthLimiter {
    fn default() -> Self {
        Self::new(BandwidthLimits::default())
    }
}

/// 一条写操作的字节数超出当前桶容量，调用方可分块或丢弃整包。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExceedsBurst {
    pub requested_bytes: u64,
    pub burst_bytes: u64,
}

impl Display for ExceedsBurst {
    fn fmt(&self, output: &mut Formatter<'_>) -> fmt::Result {
        write!(
            output,
            "申请的 {} 字节超出限速桶容量 {} 字节",
            self.requested_bytes, self.burst_bytes
        )
    }
}

impl Error for ExceedsBurst {}

/// 数据面同步锁只保护算术状态。流式调用的等待队列由 Tokio 按进入顺序调度。
pub struct ByteBucket {
    limited: AtomicBool,
    state: Mutex<Option<RateState>>,
    turn: AsyncMutex<()>,
    changed: watch::Sender<()>,
}

impl ByteBucket {
    pub fn new(rate: Option<ByteRate>) -> Self {
        Self {
            limited: AtomicBool::new(rate.is_some()),
            state: Mutex::new(rate.map(|rate| RateState::full(rate, Instant::now()))),
            turn: AsyncMutex::new(()),
            changed: watch::channel(()).0,
        }
    }

    /// 改速时结算旧速率累计的余额，再按新容量截断。连续刷新配置不会发放额外额度。
    pub fn replace(&self, rate: Option<ByteRate>) {
        let mut state = self.state();
        if state.as_ref().map(|state| state.rate) == rate {
            return;
        }
        let now = Instant::now();
        *state = rate.map(|rate| {
            let mut next = RateState::full(rate, now);
            if let Some(previous) = state.as_mut() {
                previous.refill(now);
                next.credit = next.credit.min(previous.credit);
            }
            next
        });
        self.limited.store(rate.is_some(), Ordering::Release);
        self.changed.send_modify(|_| {});
    }

    /// 申请整包预算。额度不足或报文大于突发容量时立即返回 false。
    pub fn try_acquire(&self, bytes: u64) -> bool {
        bytes == 0
            || !self.limited.load(Ordering::Acquire)
            || matches!(self.reserve(bytes), Reserve::Ready)
    }

    /// 申请流式预算。等待期间取消不会扣减额度，已有输出只在持有额度后开始写入。
    pub async fn acquire(&self, bytes: u64) -> Result<(), ExceedsBurst> {
        if bytes == 0 || !self.limited.load(Ordering::Acquire) {
            return Ok(());
        }
        let _turn = self.turn.lock().await;
        let mut changed = self.changed.subscribe();
        loop {
            match self.reserve(bytes) {
                Reserve::Ready => return Ok(()),
                Reserve::Wait(delay) => tokio::select! {
                    _ = changed.changed() => (),
                    _ = sleep(delay) => (),
                },
                Reserve::TooLarge(burst_bytes) => {
                    return Err(ExceedsBurst {
                        requested_bytes: bytes,
                        burst_bytes,
                    });
                }
            }
        }
    }

    fn state(&self) -> MutexGuard<'_, Option<RateState>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn reserve(&self, bytes: u64) -> Reserve {
        let mut current = self.state();
        let Some(state) = current.as_mut() else {
            return Reserve::Ready;
        };
        if bytes > state.rate.burst_bytes.get() {
            return Reserve::TooLarge(state.rate.burst_bytes.get());
        }
        state.refill(Instant::now());
        let cost = scaled_bytes(bytes);
        if let Some(remaining) = state.credit.checked_sub(cost) {
            state.credit = remaining;
            return Reserve::Ready;
        }
        let nanos = (cost - state.credit).div_ceil(u128::from(state.rate.bytes_per_second.get()));
        let sleep_nanos = nanos.min(MAX_SLEEP.as_nanos()) as u64;
        Reserve::Wait(Duration::from_nanos(sleep_nanos))
    }
}

struct RateState {
    rate: ByteRate,
    credit: u128,
    updated_at: Instant,
}

impl RateState {
    fn full(rate: ByteRate, now: Instant) -> Self {
        Self {
            credit: scaled_bytes(rate.burst_bytes.get()),
            rate,
            updated_at: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        // 用定点整数保留不足一个字节的余量，避免高频申请因舍入损失额度。
        let elapsed = now.saturating_duration_since(self.updated_at).as_nanos();
        let gained = elapsed.saturating_mul(u128::from(self.rate.bytes_per_second.get()));
        self.credit = self
            .credit
            .saturating_add(gained)
            .min(scaled_bytes(self.rate.burst_bytes.get()));
        self.updated_at = now;
    }
}

enum Reserve {
    Ready,
    Wait(Duration),
    TooLarge(u64),
}

fn scaled_bytes(bytes: u64) -> u128 {
    u128::from(bytes) * NANOS_PER_SECOND
}

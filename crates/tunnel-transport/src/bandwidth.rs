//! 以单调时钟落实映射总限额和逐连接双向限额

use std::{
    error::Error,
    fmt::{self, Display, Formatter},
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Mutex as AsyncMutex, watch},
    time::Instant,
};
pub use tunnel_protocol::bandwidth::{BandwidthLimits, ByteRate, DeviceBandwidthLimits};

mod connection;
mod provider;
pub use connection::{ConnectionBandwidth, ConnectionBucket};
pub use provider::ProviderBandwidth;

const NANOS_PER_SECOND: u128 = 1_000_000_000;
const MAX_SLEEP: Duration = Duration::from_secs(3_600);
const MAPPING_LIMITED: u8 = 1;
const CONNECTION_LIMITED: u8 = 2;

/// 同一映射共享预算，存量连接随新策略更新
pub struct BandwidthLimiter {
    ingress: MappingBucket,
    egress: MappingBucket,
}

impl BandwidthLimiter {
    pub fn new(limits: BandwidthLimits) -> Self {
        Self {
            ingress: MappingBucket::new(limits.ingress, limits.connection_ingress),
            egress: MappingBucket::new(limits.egress, limits.connection_egress),
        }
    }

    pub fn replace(&self, limits: BandwidthLimits) {
        self.ingress
            .replace(limits.ingress, limits.connection_ingress);
        self.egress.replace(limits.egress, limits.connection_egress);
    }

    pub fn limits(&self) -> BandwidthLimits {
        let (ingress, connection_ingress) = self.ingress.rates();
        let (egress, connection_egress) = self.egress.rates();
        BandwidthLimits {
            ingress,
            egress,
            connection_ingress,
            connection_egress,
        }
    }

    /// 建立一条 TCP 连接或一个 UDP 会话的独享预算
    pub fn connection_with_defaults<'a>(
        &'a self,
        defaults: Option<&'a ProviderBandwidth>,
    ) -> ConnectionBandwidth<'a> {
        self.connection_with_override(defaults, None)
    }

    /// 单链路限额在现有映射和设备预算之上继续收紧
    pub fn connection_with_override<'a>(
        &'a self,
        defaults: Option<&'a ProviderBandwidth>,
        limit: Option<&'a ProviderBandwidth>,
    ) -> ConnectionBandwidth<'a> {
        ConnectionBandwidth {
            ingress: ConnectionBucket::new(
                &self.ingress,
                defaults.map(|value| &value.ingress),
                limit.map(|value| &value.ingress),
            ),
            egress: ConnectionBucket::new(
                &self.egress,
                defaults.map(|value| &value.egress),
                limit.map(|value| &value.egress),
            ),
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

/// 每个方向仅用短同步锁检查并扣减两级额度
struct MappingBucket {
    limited: AtomicU8,
    state: Mutex<DirectionState>,
    turn: AsyncMutex<()>,
    changed: watch::Sender<()>,
}

struct DirectionState {
    credit: Option<RateState>,
    connection_rate: Option<ByteRate>,
    connection_changed_at: Instant,
}

impl MappingBucket {
    fn new(rate: Option<ByteRate>, connection_rate: Option<ByteRate>) -> Self {
        let now = Instant::now();
        Self {
            limited: AtomicU8::new(limit_flags(rate, connection_rate)),
            state: Mutex::new(DirectionState {
                credit: rate.map(|rate| RateState::full(rate, now)),
                connection_rate,
                connection_changed_at: now,
            }),
            turn: AsyncMutex::new(()),
            changed: watch::channel(()).0,
        }
    }

    fn replace(&self, rate: Option<ByteRate>, connection_rate: Option<ByteRate>) {
        let mut state = self.state();
        if state.credit.as_ref().map(|state| state.rate) == rate
            && state.connection_rate == connection_rate
        {
            return;
        }
        let now = Instant::now();
        RateState::replace(&mut state.credit, rate, now);
        if state.connection_rate != connection_rate {
            state.connection_rate = connection_rate;
            state.connection_changed_at = now;
        }
        self.limited
            .store(limit_flags(rate, connection_rate), Ordering::Release);
        self.changed.send_modify(|_| {});
    }

    fn rates(&self) -> (Option<ByteRate>, Option<ByteRate>) {
        let state = self.state();
        (
            state.credit.as_ref().map(|credit| credit.rate),
            state.connection_rate,
        )
    }

    fn state(&self) -> MutexGuard<'_, DirectionState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn limit_flags(mapping: Option<ByteRate>, connection: Option<ByteRate>) -> u8 {
    let mut flags = 0;
    if mapping.is_some() {
        flags |= MAPPING_LIMITED;
    }
    if connection.is_some() {
        flags |= CONNECTION_LIMITED;
    }
    flags
}

struct RateState {
    rate: ByteRate,
    credit: u128,
    updated_at: Instant,
}

impl RateState {
    /// 改速时先按旧策略结算至配置生效时刻，切换后仍保留原余额上界
    fn replace(current: &mut Option<Self>, rate: Option<ByteRate>, changed_at: Instant) {
        if current.as_ref().map(|state| state.rate) == rate {
            return;
        }
        *current = rate.map(|rate| {
            let mut next = Self::full(rate, changed_at);
            if let Some(previous) = current {
                previous.refill(changed_at);
                next.credit = next.credit.min(previous.credit);
            }
            next
        });
    }

    fn full(rate: ByteRate, now: Instant) -> Self {
        Self {
            credit: scaled_bytes(rate.burst_bytes.get()),
            rate,
            updated_at: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        // 用定点整数保留不足一个字节的余量，避免高频申请因舍入损失额度。
        let now = now.max(self.updated_at);
        let elapsed = now.duration_since(self.updated_at).as_nanos();
        let gained = elapsed.saturating_mul(u128::from(self.rate.bytes_per_second.get()));
        self.credit = self
            .credit
            .saturating_add(gained)
            .min(scaled_bytes(self.rate.burst_bytes.get()));
        self.updated_at = now;
    }

    fn delay(&mut self, bytes: u64, now: Instant) -> Result<Option<Duration>, ExceedsBurst> {
        if bytes > self.rate.burst_bytes.get() {
            return Err(ExceedsBurst {
                requested_bytes: bytes,
                burst_bytes: self.rate.burst_bytes.get(),
            });
        }
        self.refill(now);
        let missing = scaled_bytes(bytes).saturating_sub(self.credit);
        if missing == 0 {
            return Ok(None);
        }
        let nanos = missing.div_ceil(u128::from(self.rate.bytes_per_second.get()));
        Ok(Some(Duration::from_nanos(
            nanos.min(MAX_SLEEP.as_nanos()) as u64
        )))
    }
}

enum Reservation {
    Ready,
    ConnectionWait(Duration),
    MappingWait(Duration),
}

fn scaled_bytes(bytes: u64) -> u128 {
    u128::from(bytes) * NANOS_PER_SECOND
}

//! 工作票据从控制队列送入到提供端确认的耗时

use std::{
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

/// 使用固定边界控制指标基数，边界单位为毫秒。
pub const WORK_WAIT_BUCKETS_MS: [u64; 8] = [5, 10, 25, 50, 100, 250, 1000, 5000];

/// 绑定样本只属于当前控制会话，控制重连时重新观测。
#[derive(Clone, Copy)]
pub struct WorkSample {
    observed: Instant,
    pub elapsed: Duration,
}

impl WorkSample {
    pub fn age(&self) -> Duration {
        self.observed.elapsed()
    }
}

#[derive(Default)]
pub struct ProviderLatency(Mutex<Option<WorkSample>>);

impl ProviderLatency {
    pub fn latest(&self) -> Option<WorkSample> {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn record(&self, elapsed: Duration) {
        let mut latest = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *latest = Some(WorkSample {
            observed: Instant::now(),
            elapsed,
        });
    }
}

#[derive(Default)]
pub struct WorkMetrics {
    pub relay: super::RelayWorkMetrics,
    buckets: [AtomicU64; WORK_WAIT_BUCKETS_MS.len() + 1],
    bound_micros: AtomicU64,
    timed_out: AtomicU64,
    closed: AtomicU64,
    cancelled: AtomicU64,
    queue_rejected: AtomicU64,
}

pub struct WorkSnapshot {
    pub buckets: [u64; WORK_WAIT_BUCKETS_MS.len() + 1],
    pub bound_micros: u64,
    pub timed_out: u64,
    pub closed: u64,
    pub cancelled: u64,
    pub queue_rejected: u64,
}

impl WorkMetrics {
    pub fn queue_rejected(&self) {
        self.queue_rejected.fetch_add(1, Relaxed);
    }

    pub fn wait(&self) -> WorkWait<'_> {
        WorkWait {
            metrics: self,
            started: Instant::now(),
            completed: false,
        }
    }

    pub fn snapshot(&self) -> WorkSnapshot {
        WorkSnapshot {
            buckets: self.buckets.each_ref().map(|bucket| bucket.load(Relaxed)),
            bound_micros: self.bound_micros.load(Relaxed),
            timed_out: self.timed_out.load(Relaxed),
            closed: self.closed.load(Relaxed),
            cancelled: self.cancelled.load(Relaxed),
            queue_rejected: self.queue_rejected.load(Relaxed),
        }
    }
}

pub struct WorkWait<'a> {
    metrics: &'a WorkMetrics,
    started: Instant,
    completed: bool,
}

impl WorkWait<'_> {
    pub fn bound(mut self, provider: &ProviderLatency) {
        let elapsed = self.started.elapsed();
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        let index = WORK_WAIT_BUCKETS_MS
            .partition_point(|boundary| Duration::from_millis(*boundary) < elapsed);
        self.metrics.buckets[index].fetch_add(1, Relaxed);
        self.metrics.bound_micros.fetch_add(micros, Relaxed);
        provider.record(elapsed);
        self.completed = true;
    }

    pub fn timed_out(mut self) {
        self.metrics.timed_out.fetch_add(1, Relaxed);
        self.completed = true;
    }

    pub fn closed(mut self) {
        self.metrics.closed.fetch_add(1, Relaxed);
        self.completed = true;
    }
}

impl Drop for WorkWait<'_> {
    fn drop(&mut self) {
        // 请求任务被撤销时没有应答，只计入取消，不污染成功耗时分布。
        if !self.completed {
            self.metrics.cancelled.fetch_add(1, Relaxed);
        }
    }
}

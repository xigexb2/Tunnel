//! 根据实际工作连接需求和拨号耗时，为默认非复用中继保留少量备用连接。
//!
//! 创建时间：2026-12-30T12:50:25+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::PoolTiming;
use anyhow::Result;
use futures_util::{FutureExt, StreamExt};
use std::{
    collections::VecDeque,
    future::pending,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tokio::{
    sync::Notify,
    task::JoinSet,
    time::{Instant, sleep_until},
};
use tunnel_transport::{RelayConnector, Socket};

pub(super) struct Reserve {
    timing: PoolTiming,
    state: Mutex<State>,
    demand: Notify,
}

struct State {
    idle: VecDeque<Idle>,
    load: Load,
}

struct Idle {
    socket: Socket,
    expires: Instant,
}

/// 以连续完整窗口估计真实业务速率，后台拨号只更新耗时，不计入业务次数。
struct Load {
    limit: usize,
    window: Duration,
    end: Instant,
    previous: u32,
    current: u32,
    latency: Duration,
    target: usize,
    retry_after: Instant,
    backoff: Duration,
}

impl Load {
    fn new(limit: usize, window: Duration, now: Instant) -> Self {
        Self {
            limit,
            window,
            end: now + window,
            previous: 0,
            current: 0,
            latency: Duration::ZERO,
            target: 0,
            retry_after: now,
            backoff: window,
        }
    }

    /// 以最近拨号样本的四分之一权重平滑抖动。
    fn observe_dial(&mut self, elapsed: Duration) {
        self.latency = if self.latency.is_zero() {
            elapsed
        } else {
            (self.latency * 3 + elapsed) / 4
        };
    }

    /// 使用两个窗口中较低的成功速率乘以平均拨号时间，向下取整得到预计重叠拨号数。
    fn served(&mut self, now: Instant) {
        if now < self.retry_after {
            return;
        }
        if now >= self.end + self.window {
            self.previous = 0;
            self.current = 0;
            self.target = 0;
            self.end = now + self.window;
        } else if now >= self.end {
            let sustained = self.previous.min(self.current);
            self.target = if sustained < 2 {
                0
            } else {
                let overlap =
                    self.latency.as_nanos() * u128::from(sustained) / self.window.as_nanos();
                overlap.min(self.limit as u128) as usize
            };
            self.previous = self.current;
            self.current = 0;
            self.end += self.window;
        }
        self.current = self.current.saturating_add(1);
    }

    /// 拨号失败先停止预测，新的预热必须重新积累两轮有效需求。
    fn failed(&mut self, now: Instant) {
        if now < self.retry_after {
            return;
        }
        self.retry_after = now + self.backoff;
        self.backoff = (self.backoff * 2).min(Duration::from_secs(30));
        self.end = self.retry_after + self.window;
        self.previous = 0;
        self.current = 0;
        self.target = 0;
        self.latency = Duration::ZERO;
    }

    fn wants_more(&self, count: usize, now: Instant) -> bool {
        count < self.target && now < self.end
    }
}

impl Reserve {
    pub(super) fn new(limit: usize, timing: PoolTiming) -> Self {
        Self {
            timing,
            state: Mutex::new(State {
                idle: VecDeque::with_capacity(limit),
                load: Load::new(limit, timing.refill, Instant::now()),
            }),
            demand: Notify::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 先移出候选连接再检查可用性，锁内不轮询网络。
    pub(super) async fn take(&self, connector: &RelayConnector) -> Result<Socket> {
        loop {
            let candidate = self.state().idle.pop_front();
            let Some(mut entry) = candidate else { break };
            if entry.expires > Instant::now() && entry.socket.next().now_or_never().is_none() {
                self.served(None);
                tracing::debug!("工作连接池命中");
                return Ok(entry.socket);
            }
        }
        let start = Instant::now();
        let result = connector.connect().await;
        if result.is_ok() {
            self.served(Some(start.elapsed()));
        } else {
            self.state().load.failed(Instant::now());
        }
        result
    }

    fn served(&self, elapsed: Option<Duration>) {
        let mut state = self.state();
        let now = Instant::now();
        if let Some(elapsed) = elapsed {
            state.load.observe_dial(elapsed);
        }
        state.load.served(now);
        if state.load.wants_more(state.idle.len(), now) {
            self.demand.notify_one();
        }
    }

    /// 空池时休眠，只有真实需求能触发拨号。过期定时器只负责回收。
    pub(super) async fn run(self: Arc<Self>, connector: Arc<RelayConnector>) {
        let mut dialing = JoinSet::new();
        loop {
            let expires = self.state().idle.front().map(|entry| entry.expires);
            tokio::select! {
                _ = async {
                    match expires {
                        Some(at) => sleep_until(at).await,
                        None => pending().await,
                    }
                } => {
                    let now = Instant::now();
                    self.state().idle.retain(|entry| entry.expires > now);
                }
                _ = self.demand.notified(), if dialing.is_empty() => {
                    if !self.needs_connection() {
                        continue;
                    }
                    // 每次只发起一次备用拨号。并发业务产生的额外信号由 Notify 合并。
                    let connector = connector.clone();
                    dialing.spawn(async move {
                        let start = Instant::now();
                        connector.connect().await.map(|socket| (socket, start.elapsed()))
                    });
                }
                Some(result) = dialing.join_next() => {
                    let mut state = self.state();
                    let now = Instant::now();
                    match result {
                        Ok(Ok((socket, elapsed))) => {
                            state.load.observe_dial(elapsed);
                            state.load.backoff = self.timing.refill;
                            if state.load.wants_more(state.idle.len(), now) {
                                let expires = now + self.timing.idle;
                                state.idle.push_back(Idle { socket, expires });
                                tracing::debug!(idle = state.idle.len(), "按需补充工作连接");
                            }
                        }
                        Ok(Err(error)) => {
                            state.load.failed(now);
                            tracing::debug!(%error, "工作连接预热失败");
                        }
                        Err(error) => {
                            state.load.failed(now);
                            tracing::debug!(%error, "工作连接预热任务异常结束");
                        }
                    }
                }
            }
        }
    }

    fn needs_connection(&self) -> bool {
        let state = self.state();
        state.load.wants_more(state.idle.len(), Instant::now())
    }
}

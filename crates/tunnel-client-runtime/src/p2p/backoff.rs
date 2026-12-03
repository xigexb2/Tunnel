//! 每个访问监听只有一个恢复探测，健康流量可正常并行直连。

use std::{
    collections::VecDeque,
    sync::{Mutex, MutexGuard},
    time::Duration,
};
use tokio::time::Instant;
use tunnel_protocol::{managed_visitors::XtcpRetryPolicy, p2p::BackoffReason};

const RETRY_WINDOW: Duration = Duration::from_secs(3600);

#[derive(Default)]
pub(crate) struct Backoff(Mutex<State>);

#[derive(Default)]
struct State {
    generation: u64,
    failed_at: Option<Instant>,
    recovering: bool,
    retries: VecDeque<Instant>,
}

pub(crate) struct Probe<'a> {
    backoff: &'a Backoff,
    generation: u64,
    recovering: bool,
}

impl Backoff {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn start(
        &self,
        policy: Option<XtcpRetryPolicy>,
    ) -> Result<Probe<'_>, BackoffReason> {
        let mut state = self.state();
        if let Some(failed_at) = state.failed_at {
            let now = Instant::now();
            let interval = Duration::from_secs(u64::from(
                policy.unwrap_or_default().min_retry_interval_seconds,
            ));
            if state.recovering || now.duration_since(failed_at) < interval {
                return Err(BackoffReason::Cooldown);
            }
            if let Some(policy) = policy {
                while state
                    .retries
                    .front()
                    .is_some_and(|last| now.duration_since(*last) >= RETRY_WINDOW)
                {
                    state.retries.pop_front();
                }
                if state.retries.len() >= usize::from(policy.max_retries_per_hour) {
                    return Err(BackoffReason::RetryBudget);
                }
                state.retries.push_back(now);
            }
            state.recovering = true;
        }
        Ok(Probe {
            backoff: self,
            generation: state.generation,
            recovering: state.recovering,
        })
    }
}

impl Probe<'_> {
    /// 返回是否可以选择本次直连，过期协商转入授权中继。
    pub(crate) fn ready(&mut self) -> bool {
        let mut state = self.backoff.state();
        if state.generation != self.generation {
            self.recovering = false;
            return false;
        }
        if self.recovering {
            state.generation = state.generation.wrapping_add(1);
            state.failed_at = None;
            state.recovering = false;
            self.generation = state.generation;
        }
        self.recovering = false;
        true
    }

    pub(crate) fn failed(&mut self) {
        let mut state = self.backoff.state();
        if state.generation == self.generation {
            state.generation = state.generation.wrapping_add(1);
            state.failed_at = Some(Instant::now());
            state.recovering = false;
        }
        self.recovering = false;
    }
}

impl Drop for Probe<'_> {
    fn drop(&mut self) {
        if self.recovering {
            self.failed();
        }
    }
}

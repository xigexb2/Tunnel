//! 只有两次独立的开流超时才调整直连优先级。

use std::{sync::Mutex, time::Duration};
use tokio::time::Instant;

const CONFIRM_WINDOW: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(super) struct Health(Mutex<State>);

#[derive(Default)]
struct State {
    last_ready: Option<Instant>,
    first_timeout: Option<Instant>,
}

impl Health {
    pub(super) fn ready(&self) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.last_ready = Some(Instant::now());
        state.first_timeout = None;
    }

    pub(super) fn timed_out(&self, started: Instant) -> bool {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.last_ready.is_some_and(|ready| ready >= started) {
            return false;
        }
        let now = Instant::now();
        match state.first_timeout {
            Some(first) if now.duration_since(first) <= CONFIRM_WINDOW => started >= first,
            _ => {
                state.first_timeout = Some(now);
                false
            }
        }
    }

    pub(super) fn recovered_since(&self, started: Instant) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last_ready
            .is_some_and(|ready| ready >= started)
    }
}

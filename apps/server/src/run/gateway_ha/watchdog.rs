//! 使用独立线程守住本地期限，异步运行时饱和时也能关闭整个服务进程

use anyhow::{Context, Result};
use std::{
    sync::{Arc, Condvar, Mutex, PoisonError},
    time::Instant,
};
use tokio::sync::oneshot;

const RECOVERY_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

pub(super) struct Watchdog(Handle);

#[derive(Clone)]
pub(super) struct Handle(Arc<Clock>);

struct Clock {
    state: Mutex<State>,
    changed: Condvar,
}

struct State {
    deadline: Instant,
    hard_deadline: Instant,
    grace: std::time::Duration,
    stopped: bool,
    renewal_confirmed: bool,
    draining: bool,
}

impl Watchdog {
    pub(super) fn start(deadline: Instant, cancel: Option<oneshot::Sender<()>>) -> Result<Self> {
        let grace = if cancel.is_some() {
            RECOVERY_GRACE
        } else {
            std::time::Duration::ZERO
        };
        let handle = Handle(Arc::new(Clock {
            state: Mutex::new(State {
                deadline,
                hard_deadline: deadline + grace,
                grace,
                stopped: false,
                renewal_confirmed: true,
                draining: false,
            }),
            changed: Condvar::new(),
        }));
        let reader = handle.clone();
        std::thread::Builder::new()
            .name("gateway-lease".to_owned())
            .spawn(move || reader.run(cancel))
            .context("启动网关租约监控线程失败")?;
        Ok(Self(handle))
    }

    pub(super) fn handle(&self) -> Handle {
        self.0.clone()
    }

    pub(super) fn retire(&self) {
        let mut state = self
            .0
            .0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.stopped = true;
        self.0.0.changed.notify_one();
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.retire();
    }
}

impl Handle {
    pub(super) fn is_ready(&self) -> bool {
        let state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.renewal_confirmed
            && !state.draining
            && !state.stopped
            && state.deadline > Instant::now()
    }

    pub(super) fn renewal_lost(&self) {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.renewal_confirmed = false;
    }

    pub(super) fn start_draining(&self) {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.draining = true;
    }

    pub(super) fn advance(&self, deadline: Instant) {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        // 到达本地截止点后，迟到的查询结果不能重新打开入口
        if state.deadline > Instant::now() {
            state.deadline = deadline;
            state.hard_deadline = deadline + state.grace;
            state.renewal_confirmed = true;
            self.0.changed.notify_one();
        }
    }

    pub(super) fn invalidate(&self) {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.renewal_confirmed = false;
        // 数据库明确拒绝本代续租，可能已有其他活动实例，立即结束进程。
        state.hard_deadline = Instant::now();
        state.deadline = state.hard_deadline;
        self.0.changed.notify_one();
    }

    fn run(self, mut cancel: Option<oneshot::Sender<()>>) {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if state.stopped {
                return;
            }
            let now = Instant::now();
            if now >= state.hard_deadline {
                drop(state);
                // 进程冻结或运行时未在安全窗口结束时，仍强制关闭所有本代连接。
                eprintln!("网关运行租约已失效，关闭全部入口与连接");
                std::process::exit(1);
            }
            if now >= state.deadline
                && let Some(cancel) = cancel.take()
            {
                state.draining = true;
                let _ = cancel.send(());
            }
            let next = if cancel.is_some() {
                state.deadline
            } else {
                state.hard_deadline
            };
            (state, _) = self
                .0
                .changed
                .wait_timeout(state, next.saturating_duration_since(now))
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

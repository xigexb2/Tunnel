//! 使用独立线程守住本地期限，异步运行时饱和时也能关闭整个服务进程

use anyhow::{Context, Result};
use std::{
    sync::{Arc, Condvar, Mutex, PoisonError},
    time::Instant,
};

pub(super) struct Watchdog(Handle);

#[derive(Clone)]
pub(super) struct Handle(Arc<Clock>);

struct Clock {
    state: Mutex<State>,
    changed: Condvar,
}

struct State {
    deadline: Instant,
    stopped: bool,
    renewal_confirmed: bool,
    draining: bool,
}

impl Watchdog {
    pub(super) fn start(deadline: Instant) -> Result<Self> {
        let handle = Handle(Arc::new(Clock {
            state: Mutex::new(State {
                deadline,
                stopped: false,
                renewal_confirmed: true,
                draining: false,
            }),
            changed: Condvar::new(),
        }));
        let reader = handle.clone();
        std::thread::Builder::new()
            .name("gateway-lease".to_owned())
            .spawn(move || reader.run())
            .context("启动网关租约监控线程失败")?;
        Ok(Self(handle))
    }

    pub(super) fn handle(&self) -> Handle {
        self.0.clone()
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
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
            state.renewal_confirmed = true;
            self.0.changed.notify_one();
        }
    }

    pub(super) fn invalidate(&self) {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.renewal_confirmed = false;
        state.deadline = Instant::now();
        self.0.changed.notify_one();
    }

    fn run(self) {
        let mut state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if state.stopped {
                return;
            }
            let remaining = state.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                drop(state);
                // 进程退出统一回收脱离任务树的 HTTP、原生、QUIC 与 KCP 存量连接
                eprintln!("网关运行租约已失效，关闭全部入口与连接");
                std::process::exit(1);
            }
            (state, _) = self
                .0
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

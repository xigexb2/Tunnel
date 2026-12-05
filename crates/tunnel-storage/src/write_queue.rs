//! SQLite 写事务按管理与流量两类分别限量，两个队列同时等待时交替放行。

use crate::Database;
use sqlx::Error;
use std::{
    collections::VecDeque,
    future::Future,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

const QUEUE_LIMITS: [usize; 2] = [64, 16];
const WAIT_LIMIT: Duration = Duration::from_secs(5);
const OBSERVATION_THRESHOLD: Duration = Duration::from_millis(20);

/// SQLite 写入排队类别，管理和流量分别保留有界等待量
#[derive(Clone, Copy, Debug)]
pub(super) enum Lane {
    Management,
    Traffic,
}

/// 本进程 SQLite 写入准入队列，一次只发放一个写许可
#[derive(Default)]
pub(super) struct WriteQueue {
    inner: Mutex<Queue>,
}

#[derive(Default)]
struct Queue {
    waiting: [VecDeque<oneshot::Sender<Permit>>; 2],
    busy: bool,
    next_lane: usize,
}

impl WriteQueue {
    /// 无等待直接尝试获得许可，供可在繁忙时跳过的后台维护使用
    pub(super) fn try_idle(self: &Arc<Self>) -> Option<Permit> {
        let mut state = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if state.busy {
            return None;
        }
        state.busy = true;
        Some(Permit::new(self))
    }

    async fn acquire(self: &Arc<Self>, lane: Lane) -> sqlx::Result<Permit> {
        let receive = {
            let mut state = self.inner.lock().unwrap_or_else(|error| error.into_inner());
            let lane = lane as usize;
            // 无竞争时直接取得写入权，省去通道分配和一次加锁。
            if !state.busy {
                state.busy = true;
                state.next_lane = 1 - lane;
                return Ok(Permit::new(self));
            }
            let waiting = &mut state.waiting[lane];
            if waiting.len() >= QUEUE_LIMITS[lane] {
                waiting.retain(|sender| !sender.is_closed());
                if waiting.len() >= QUEUE_LIMITS[lane] {
                    return Err(Error::PoolTimedOut);
                }
            }
            let (ready, receive) = oneshot::channel();
            waiting.push_back(ready);
            receive
        };
        receive.await.map_err(|_| Error::PoolClosed)
    }

    fn release(self: &Arc<Self>) {
        loop {
            let ready = {
                let mut state = self.inner.lock().unwrap_or_else(|error| error.into_inner());
                let first = state.next_lane;
                let selected = [first, 1 - first]
                    .into_iter()
                    .find_map(|lane| state.waiting[lane].pop_front().map(|sender| (lane, sender)));
                let Some((lane, ready)) = selected else {
                    state.busy = false;
                    return;
                };
                state.next_lane = 1 - lane;
                ready
            };
            match ready.send(Permit::new(self)) {
                Ok(()) => return,
                Err(mut permit) => {
                    // 等待任务取消时复用当前循环，避免在持锁或递归中释放许可。
                    permit.queue.take();
                }
            }
        }
    }
}

/// 写入许可，释放后把执行机会交给下一个有效等待者
pub(super) struct Permit {
    queue: Option<Arc<WriteQueue>>,
    acquired: Instant,
}

impl Permit {
    fn new(queue: &Arc<WriteQueue>) -> Self {
        Self {
            queue: Some(queue.clone()),
            acquired: Instant::now(),
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Some(queue) = self.queue.take() {
            let elapsed = self.acquired.elapsed();
            if elapsed >= OBSERVATION_THRESHOLD {
                tracing::debug!(hold_ms = elapsed.as_millis(), "SQLite 写入许可持有耗时");
            }
            queue.release();
        }
    }
}

impl Database {
    /// SQLite 在 5 秒内取得写许可并完成传入的准入操作，超时返回连接池超时
    /// 返回许可的持有者负责保证后续写入生命周期被覆盖，外部数据库不分配此许可
    pub(super) async fn admit<T>(
        &self,
        lane: Lane,
        operation: impl Future<Output = sqlx::Result<T>>,
    ) -> sqlx::Result<(T, Option<Permit>)> {
        let Some(writer) = &self.sqlite_writer else {
            return operation.await.map(|value| (value, None));
        };
        let started = Instant::now();
        let admitted = tokio::time::timeout(WAIT_LIMIT, async {
            let permit = writer.acquire(lane).await?;
            Ok((operation.await?, Some(permit)))
        })
        .await
        .map_err(|_| Error::PoolTimedOut)?;
        let elapsed = started.elapsed();
        if elapsed >= OBSERVATION_THRESHOLD {
            tracing::debug!(?lane, wait_ms = elapsed.as_millis(), "SQLite 写入准入耗时");
        }
        admitted
    }
}

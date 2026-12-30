//! 按实际流量和阻塞情况复用工作中继，空闲时释放物理连接。
//!
//! 创建时间：2026-12-30T12:51:00+08:00
//! 版本：0.0.9
//! 作者：xigexb

mod load;
mod tracked;

use super::RelayClientTuning;
use anyhow::{Context, Result, ensure};
pub(super) use load::Lease;
use load::{BLOCKED, Load};
use std::{
    future::Future,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tokio::{
    sync::{Mutex as AsyncMutex, Notify},
    task::JoinHandle,
    time::{Instant, sleep, sleep_until, timeout},
};

/// 每次借出只复制打开子流的句柄，连接本身由池持有。
pub(super) trait Peer: Send + 'static {
    type Handle: Send;

    fn available(&self) -> bool;
    fn take(&mut self) -> Self::Handle;
}

pub(super) struct Carriers<P> {
    state: Arc<Mutex<Pool<P>>>,
    // 同一配置最多一个握手在途，已有可用连接的请求不等待扩容。
    dial: AsyncMutex<()>,
    installed: Notify,
    idle: Duration,
    cooldown: Duration,
    expansion_timeout: Duration,
}

struct Pool<P> {
    entries: Vec<Entry<P>>,
    limit: usize,
    expand_after: Instant,
    expansion_backoff: Duration,
    retry_after: Instant,
}

struct Entry<P> {
    peer: P,
    load: Arc<Load>,
    reaper: JoinHandle<()>,
}

impl<P> Drop for Entry<P> {
    fn drop(&mut self) {
        self.reaper.abort();
    }
}

impl<P: Peer> Pool<P> {
    /// 低负载优先集中在已有业务的连接，其他空闲连接才有机会退出。
    /// 全部繁忙时，只有新业务能触发扩容；到达上限后选活跃流最少的一条。
    fn reuse(&mut self, allow_growth: bool) -> Option<(P::Handle, Lease)> {
        self.entries.retain(|entry| entry.peer.available());
        let index = self
            .entries
            .iter()
            .enumerate()
            .min_by_key(|(_, entry)| {
                let active = entry.load.active();
                (entry.load.pressure(), active == 0, active)
            })?
            .0;
        let available = self.entries.len() < self.limit;
        let entry = &mut self.entries[index];
        if allow_growth && available && Instant::now() >= self.expand_after && entry.load.pressure()
        {
            return None;
        }
        Some((entry.peer.take(), entry.load.acquire()))
    }
}

impl<P: Peer> Carriers<P> {
    pub(super) fn new(pool_size: u8, tuning: RelayClientTuning) -> Self {
        let limit = usize::from(pool_size.max(1));
        let now = Instant::now();
        Self {
            state: Arc::new(Mutex::new(Pool {
                entries: Vec::with_capacity(limit),
                limit,
                expand_after: now,
                expansion_backoff: Duration::ZERO,
                retry_after: now,
            })),
            dial: AsyncMutex::new(()),
            installed: Notify::new(),
            idle: Duration::from_millis(tuning.pool_idle_ms.into()),
            cooldown: Duration::from_millis(tuning.pool_refill_ms.into()),
            expansion_timeout: Duration::from_millis((tuning.dial_timeout_ms / 2).min(1500).into()),
        }
    }

    fn pool(&self) -> MutexGuard<'_, Pool<P>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// QUIC 流额度不足时保留原等待，直到其他承载可用或允许扩容。
    /// 所有槽均有等待者时无需定时复查，所有等待均由外层拨号期限和控制会话共同约束。
    pub(super) async fn wait_to_reselect(&self, waiting: usize) {
        if waiting >= self.pool().limit {
            return std::future::pending().await;
        }
        sleep(BLOCKED).await;
        loop {
            let installed = self.installed.notified();
            let at = {
                let mut pool = self.pool();
                pool.entries.retain(|entry| entry.peer.available());
                if pool.entries.iter().any(|entry| !entry.load.pressure()) {
                    return;
                }
                if pool.entries.len() < pool.limit {
                    pool.expand_after.max(pool.retry_after)
                } else {
                    // 已达上限时仅低频复查其他承载的压力是否解除。
                    Instant::now() + self.cooldown.min(Duration::from_secs(1))
                }
            };
            if at <= Instant::now() {
                return;
            }
            tokio::select! {
                _ = installed => {}
                _ = sleep_until(at) => {}
            }
        }
    }

    /// 仅冷启动需要等待首次拨号完成。扩容失败时优先交付原有通道。
    pub(super) async fn acquire<F>(&self, dial: impl FnOnce() -> F) -> Result<(P::Handle, Lease)>
    where
        F: Future<Output = Result<P>> + Send,
    {
        if let Some(stream) = self.pool().reuse(true) {
            return Ok(stream);
        }
        let _dial = match self.dial.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                if let Some(stream) = self.pool().reuse(false) {
                    return Ok(stream);
                }
                self.dial.lock().await
            }
        };
        let expanding = {
            let mut pool = self.pool();
            if let Some(stream) = pool.reuse(true) {
                return Ok(stream);
            }
            ensure!(Instant::now() >= pool.retry_after, "中继拨号失败，等待重试");
            // 即使调用者在拨号中途取消，也不能连续发起扩容。
            pool.expand_after = Instant::now() + self.cooldown;
            !pool.entries.is_empty()
        };
        let result = if expanding {
            timeout(self.expansion_timeout, dial())
                .await
                .context("中继扩容握手超时")
                .and_then(std::convert::identity)
        } else {
            dial().await
        };
        let mut pool = self.pool();
        let now = Instant::now();
        let mut peer = match result {
            Ok(peer) => {
                pool.expand_after = now + self.cooldown;
                pool.expansion_backoff = Duration::ZERO;
                peer
            }
            Err(error) => {
                if let Some(stream) = pool.reuse(false) {
                    // 所有等待者共享扩容退避，不妨碍现有承载交付子流或断线后冷启动。
                    let delay = (pool.expansion_backoff * 2)
                        .max(self.cooldown)
                        .min(Duration::from_secs(30));
                    pool.expansion_backoff = delay;
                    pool.expand_after = now + delay;
                    tracing::debug!(%error, ?delay, "中继扩容失败，复用现有连接");
                    return Ok(stream);
                }
                pool.retry_after = now + self.cooldown;
                return Err(error);
            }
        };
        let load = Arc::new(Load::default());
        let lease = load.acquire();
        let handle = peer.take();
        if peer.available() {
            let reaper = self.reap_idle(load.clone());
            pool.entries.push(Entry { peer, load, reaper });
            self.installed.notify_waiters();
        }
        tracing::debug!(
            expanding,
            size = pool.entries.len(),
            "按业务需求建立中继连接"
        );
        Ok((handle, lease))
    }

    /// 子流打开失败时只摘除对应物理连接，避免并发重建后误删新连接。
    pub(super) fn discard(&self, lease: &Lease) {
        self.pool()
            .entries
            .retain(|entry| !lease.belongs_to(&entry.load));
    }

    /// 清理任务不持有连接池强引用，和分配过程在同一把锁下确认租约及连接代次。
    fn reap_idle(&self, load: Arc<Load>) -> JoinHandle<()> {
        let pool = Arc::downgrade(&self.state);
        let idle = self.idle;
        tokio::spawn(async move {
            loop {
                load.wait_idle(idle).await;
                let Some(state) = pool.upgrade() else { break };
                let mut pool = state.lock().unwrap_or_else(PoisonError::into_inner);
                if load.idle_for() >= idle {
                    pool.entries
                        .retain(|entry| !Arc::ptr_eq(&entry.load, &load));
                    tracing::debug!(size = pool.entries.len(), "回收空闲中继连接");
                    break;
                }
            }
        })
    }
}

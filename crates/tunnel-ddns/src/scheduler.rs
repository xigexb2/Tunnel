//! 有界 DDNS 调度租约，确保同一任务不会并发更新远端记录。

use crate::DdnsTask;
use anyhow::Result;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

#[derive(Clone, Copy, Debug)]
pub struct SchedulerConfig {
    pub maximum_parallel_tasks: usize,
    pub lease_secs: u64,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            maximum_parallel_tasks: 4,
            lease_secs: 120,
        }
    }
}

struct SchedulerInner {
    permits: Arc<Semaphore>,
    leases: Mutex<HashMap<Uuid, i64>>,
    config: SchedulerConfig,
}

#[derive(Clone)]
pub struct DdnsScheduler {
    inner: Arc<SchedulerInner>,
}

pub struct SchedulerLease {
    scheduler: DdnsScheduler,
    task_id: Uuid,
    _permit: OwnedSemaphorePermit,
}

impl DdnsScheduler {
    pub fn new(config: SchedulerConfig) -> Result<Self> {
        anyhow::ensure!(
            (1..=256).contains(&config.maximum_parallel_tasks),
            "DDNS 并发上限无效"
        );
        anyhow::ensure!(
            (10..=3_600).contains(&config.lease_secs),
            "DDNS 租约时长无效"
        );
        Ok(Self {
            inner: Arc::new(SchedulerInner {
                permits: Arc::new(Semaphore::new(config.maximum_parallel_tasks)),
                leases: Mutex::new(HashMap::new()),
                config,
            }),
        })
    }

    pub async fn try_start(&self, task: &DdnsTask, now: i64) -> Result<Option<SchedulerLease>> {
        task.validate()?;
        let permit = match self.inner.permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => return Ok(None),
        };
        let mut leases = self.inner.leases.lock().await;
        if leases.get(&task.id).is_some_and(|expires| *expires > now) {
            return Ok(None);
        }
        leases.insert(
            task.id,
            now.saturating_add(self.inner.config.lease_secs as i64),
        );
        Ok(Some(SchedulerLease {
            scheduler: self.clone(),
            task_id: task.id,
            _permit: permit,
        }))
    }

    pub async fn reap_expired(&self, now: i64) -> usize {
        let mut leases = self.inner.leases.lock().await;
        let before = leases.len();
        leases.retain(|_, expires| *expires > now);
        before.saturating_sub(leases.len())
    }

    pub async fn active_tasks(&self) -> usize {
        self.inner.leases.lock().await.len()
    }
}

impl SchedulerLease {
    pub async fn finish(self) {
        let mut leases = self.scheduler.inner.leases.lock().await;
        leases.remove(&self.task_id);
    }

    pub fn task_id(&self) -> Uuid {
        self.task_id
    }

    pub async fn extend(&self, now: i64) {
        let mut leases = self.scheduler.inner.leases.lock().await;
        if let Some(expires) = leases.get_mut(&self.task_id) {
            *expires = now.saturating_add(self.scheduler.inner.config.lease_secs as i64);
        }
    }
}

impl Drop for SchedulerLease {
    fn drop(&mut self) {
        // 许可证由 RAII 立即释放，数据库租约由下一次 reap_expired 清理。
    }
}

pub fn retry_delay(attempt: u16, base: Duration, maximum: Duration) -> Duration {
    let shift = u32::from(attempt.saturating_sub(1)).min(10);
    base.saturating_mul(1_u32 << shift).min(maximum)
}

use super::SourceKey;
use anyhow::{Result, ensure};
use std::{collections::HashMap, net::IpAddr, sync::Mutex};

/// 映射级连接和来源配额，调用方持有返回的租约直到连接关闭。
pub struct SourceQuota {
    total: usize,
    per_source: usize,
    aggregate_v6_64: bool,
    state: Mutex<(usize, HashMap<SourceKey, usize>)>,
}

pub struct ConnectionLease<'a> {
    quota: &'a SourceQuota,
    source: SourceKey,
}

impl SourceQuota {
    pub fn new(total: usize, per_source: usize, aggregate_v6_64: bool) -> Result<Self> {
        ensure!(total > 0 && total <= 1_000_000, "连接总量配额无效");
        ensure!(per_source > 0 && per_source <= total, "来源配额无效");
        Ok(Self {
            total,
            per_source,
            aggregate_v6_64,
            state: Mutex::new((0, HashMap::new())),
        })
    }

    pub fn try_acquire(&self, source: IpAddr) -> Option<ConnectionLease<'_>> {
        let key = SourceKey::from_ip(source, self.aggregate_v6_64);
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let current = state.1.get(&key).copied().unwrap_or_default();
        if state.0 >= self.total || current >= self.per_source {
            return None;
        }
        state.0 += 1;
        state.1.insert(key.clone(), current + 1);
        Some(ConnectionLease {
            quota: self,
            source: key,
        })
    }

    pub fn active(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .0
    }
}

impl Drop for ConnectionLease<'_> {
    fn drop(&mut self) {
        let mut state = self
            .quota
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.0 = state.0.saturating_sub(1);
        if let Some(count) = state.1.get_mut(&self.source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.1.remove(&self.source);
            }
        }
    }
}

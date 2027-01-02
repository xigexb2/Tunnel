//! 单条活动链路的生命周期、统计和事件发射。

use super::{ActiveLink, lock};
use crate::history::now_ms;
use crate::{ActivityEvent, ActivityPhase};
use std::{future::pending, sync::atomic::Ordering};
use tokio::sync::watch;
use tunnel_transport::bandwidth::{DeviceBandwidthLimits, ProviderBandwidth};

impl ActiveLink {
    /// 与连接活动共用同一标识，供各协议的检查日志关联。
    pub fn id(&self) -> uuid::Uuid {
        self.entry.id
    }

    /// 标记后端工作连接已建立，并保证重复调用只产生一次事件。
    pub fn establish(&self) {
        let now = now_ms();
        if self
            .entry
            .established_at_ms
            .compare_exchange(-1, now, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            crate::metrics::communication::established();
            self.emit(ActivityPhase::Established, None);
        }
    }

    pub fn bandwidth(&self) -> &ProviderBandwidth {
        &self.entry.bandwidth
    }

    pub fn subscribe_bandwidth(&self) -> watch::Receiver<DeviceBandwidthLimits> {
        self.entry.bandwidth_change.subscribe()
    }

    /// 转发两端可各自等待同一次关闭操作。
    pub fn subscribe_close(&self) -> watch::Receiver<bool> {
        self.entry.close.subscribe()
    }

    pub async fn closed(&self) {
        let _ = self.subscribe_close().wait_for(|closing| *closing).await;
    }

    pub async fn wait_closed(link: Option<&Self>) {
        match link {
            Some(link) => link.closed().await,
            None => pending().await,
        }
    }

    /// 入向记录访问端到目标的数据量，出向记录目标返回的数据量
    pub fn record(&self, bytes: usize, upload: bool) {
        self.record_with_kind(bytes, upload, false);
    }

    /// 记录字节与可选的数据报数量。
    pub fn record_with_kind(&self, bytes: usize, upload: bool, datagram: bool) {
        if bytes == 0 {
            return;
        }
        let entry = &self.entry;
        let counter = if upload {
            &entry.bytes_up
        } else {
            &entry.bytes_down
        };
        counter.fetch_add(bytes as u64, Ordering::Relaxed);
        if datagram {
            let counter = if upload {
                &entry.datagrams_up
            } else {
                &entry.datagrams_down
            };
            counter.fetch_add(1, Ordering::Relaxed);
        }
        self.mark_activity();
    }

    /// 汇总端侧累计值，延迟或重复的观测保持计数单调。
    pub fn record_totals(&self, up: u64, down: u64) {
        let entry = &self.entry;
        let old_up = entry.bytes_up.fetch_max(up, Ordering::Relaxed);
        let old_down = entry.bytes_down.fetch_max(down, Ordering::Relaxed);
        if up > old_up || down > old_down {
            self.mark_activity();
        }
    }

    fn mark_activity(&self) {
        self.entry.active_ms.fetch_max(
            self.entry.started.elapsed().as_millis() as u64,
            Ordering::Relaxed,
        );
    }

    pub(super) fn emit(&self, phase: ActivityPhase, close_reason: Option<String>) {
        let entry = &self.entry;
        let now = now_ms();
        let duration_ms = entry.started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let disconnected = matches!(phase, ActivityPhase::Closed | ActivityPhase::Blocked);
        entry.recorder.record(ActivityEvent {
            id: entry.id,
            phase,
            owner: entry.metadata.owner.clone(),
            path: entry.metadata.path.clone(),
            kind: entry.metadata.kind,
            transport: entry.metadata.transport,
            peer: entry.metadata.peer,
            provider: entry.metadata.provider.clone(),
            visitor: entry.metadata.visitor.clone(),
            target: entry.metadata.target.clone(),
            public_route: entry.metadata.public_route,
            endpoint_id: entry.metadata.endpoint_id.clone(),
            endpoint_path: entry.metadata.endpoint_path.clone(),
            route_mode: self.endpoint_route(),
            happened_at_ms: now,
            started_at_ms: entry.started_at_ms,
            established_at_ms: (phase == ActivityPhase::Established)
                .then_some(now)
                .or_else(|| {
                    (phase == ActivityPhase::Closed)
                        .then(|| entry.established_at_ms.load(Ordering::Acquire))
                        .filter(|value| *value > 0)
                }),
            disconnected_at_ms: disconnected.then_some(now),
            duration_ms: disconnected.then_some(duration_ms),
            bytes_up: entry.bytes_up.load(Ordering::Relaxed),
            bytes_down: entry.bytes_down.load(Ordering::Relaxed),
            datagrams_up: entry.datagrams_up.load(Ordering::Relaxed),
            datagrams_down: entry.datagrams_down.load(Ordering::Relaxed),
            security_action: Some("allow".to_owned()),
            security_rule: entry.metadata.security_rule.clone(),
            close_reason,
        });
    }
}

impl Drop for ActiveLink {
    fn drop(&mut self) {
        crate::metrics::communication::finished();
        self.emit(ActivityPhase::Closed, Some("connection_closed".to_owned()));
        let Some(registry) = self.registry.upgrade() else {
            return;
        };
        let mut registry = lock(&registry);
        registry.entries.remove(&self.entry.id);
        let owner = &self.entry.metadata.owner;
        if let Some(entries) = registry.owners.get_mut(owner) {
            entries.remove(&self.entry.order);
            if entries.is_empty() {
                registry.owners.remove(owner);
            }
        }
    }
}

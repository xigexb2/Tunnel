//! 在服务端定时复测端口池，列表读取最近结果，手动复测立即更新结果。

use super::{CheckedEntry, PROBE_GATE, Probe, Usage, merge_compat_usage};
use std::{collections::HashMap, io, sync::Arc, time::Duration};
use tokio::{
    sync::RwLock,
    time::{self, Instant, MissedTickBehavior},
};
use tunnel_gateway::{NativeIngress, PublicEndpoints};
use tunnel_protocol::endpoint_port_status::{Protocol, Usage as RemoteUsage};
use tunnel_session::State;
use tunnel_storage::PortPoolEntry;

pub(crate) const INTERVAL_SECONDS: u64 = 45;
const MAX_SAMPLE_AGE: Duration = Duration::from_secs(INTERVAL_SECONDS * 2);

#[derive(Clone)]
pub struct PortPoolProbe {
    samples: Arc<RwLock<HashMap<(Option<String>, u16), Sample>>>,
    remote: tunnel_session::EndpointPortStatusCache,
}

impl Default for PortPoolProbe {
    fn default() -> Self {
        Self::with_remote(tunnel_session::EndpointPortStatusCache::default())
    }
}

impl PortPoolProbe {
    pub fn with_remote(remote: tunnel_session::EndpointPortStatusCache) -> Self {
        Self {
            samples: Arc::new(RwLock::new(HashMap::new())),
            remote,
        }
    }
}

struct Sample {
    measured: Instant,
    allocated: (bool, bool),
    usage: Usage,
    tcp_usage: Usage,
    udp_usage: Option<Usage>,
}

impl Sample {
    fn record(checked: &CheckedEntry, measured: Instant) -> Self {
        Self {
            measured,
            allocated: (checked.entry.tcp_allocated, checked.entry.udp_allocated),
            usage: checked.usage,
            tcp_usage: checked.tcp_usage,
            udp_usage: checked.udp_usage,
        }
    }

    fn matches(&self, entry: &PortPoolEntry) -> bool {
        self.measured.elapsed() <= MAX_SAMPLE_AGE
            && self.allocated == (entry.tcp_allocated, entry.udp_allocated)
    }

    fn checked(&self, entry: PortPoolEntry) -> CheckedEntry {
        CheckedEntry {
            entry,
            usage: self.usage,
            tcp_usage: self.tcp_usage,
            udp_usage: self.udp_usage,
        }
    }
}

impl PortPoolProbe {
    pub async fn run(&self, state: &State, native: &NativeIngress, endpoints: &PublicEndpoints) {
        let mut interval = time::interval(Duration::from_secs(INTERVAL_SECONDS));
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            match self.sweep(state, native, endpoints).await {
                Ok(0) => {}
                Ok(count) => {
                    tracing::info!(target: "tunnel_console::management", runtime_event = "console.step", count, "端口池定时检测已完成")
                }
                Err(error) => tracing::warn!(%error, "端口池定时检测失败"),
            }
        }
    }

    async fn sweep(
        &self,
        state: &State,
        native: &NativeIngress,
        endpoints: &PublicEndpoints,
    ) -> anyhow::Result<usize> {
        let _mapping = state.mapping_gate.read().await;
        let _probe = PROBE_GATE.lock().await;
        let mut entries = state.db.port_pool_entries().await?;
        merge_compat_usage(&mut entries, &native.compat_port_occupation());
        let remote = self.remote_snapshot(&entries).await;
        let checked = Probe::snapshot(native, endpoints)
            .await
            .check_entries(entries, &remote)
            .await?;
        let measured = Instant::now();
        *self.samples.write().await = checked
            .iter()
            .map(|entry| {
                (
                    (entry.entry.endpoint_id.clone(), entry.entry.port),
                    Sample::record(entry, measured),
                )
            })
            .collect();
        Ok(checked.len())
    }

    pub(in crate::resources) async fn checks(
        &self,
        native: &NativeIngress,
        endpoints: &PublicEndpoints,
        mut entries: Vec<PortPoolEntry>,
    ) -> io::Result<Vec<CheckedEntry>> {
        merge_compat_usage(&mut entries, &native.compat_port_occupation());
        let remote = self.remote_snapshot(&entries).await;
        let mut checked = Vec::with_capacity(entries.len());
        let misses = self.read_samples(entries, &mut checked).await;
        if misses.is_empty() {
            return Ok(checked);
        }
        let _probe = PROBE_GATE.lock().await;
        // 等待探测锁期间，定时任务或其他请求可能已刷新缺失项。
        let misses = self.read_samples(misses, &mut checked).await;
        if !misses.is_empty() {
            let measured = Probe::snapshot(native, endpoints)
                .await
                .check_entries(misses, &remote)
                .await?;
            self.remember(&measured).await;
            checked.extend(measured);
        }
        checked.sort_unstable_by_key(|entry| entry.entry.port);
        Ok(checked)
    }

    async fn read_samples(
        &self,
        entries: Vec<PortPoolEntry>,
        checked: &mut Vec<CheckedEntry>,
    ) -> Vec<PortPoolEntry> {
        let mut misses = Vec::new();
        let samples = self.samples.read().await;
        for entry in entries {
            // Endpoint 状态由短租约上报，不能复用服务端本地探测缓存。
            if entry.endpoint_id.is_some() {
                misses.push(entry);
                continue;
            }
            match samples
                .get(&(entry.endpoint_id.clone(), entry.port))
                .filter(|sample| sample.matches(&entry))
            {
                Some(sample) => checked.push(sample.checked(entry)),
                None => misses.push(entry),
            }
        }
        misses
    }

    pub(in crate::resources) async fn remember(&self, checked: &[CheckedEntry]) {
        let measured = Instant::now();
        self.samples
            .write()
            .await
            .extend(checked.iter().map(|entry| {
                (
                    (entry.entry.endpoint_id.clone(), entry.entry.port),
                    Sample::record(entry, measured),
                )
            }));
    }

    pub(in crate::resources) async fn invalidate(&self, ports: &[u16]) {
        let mut samples = self.samples.write().await;
        samples.retain(|(_, port), _| !ports.contains(port));
    }

    pub(in crate::resources) async fn remote_snapshot(
        &self,
        entries: &[PortPoolEntry],
    ) -> HashMap<(String, u16, Protocol), RemoteUsage> {
        let mut result = HashMap::new();
        let mut endpoint_ids = entries
            .iter()
            .flat_map(|entry| entry.endpoint_ids.iter().chain(entry.endpoint_id.iter()))
            .cloned()
            .collect::<Vec<_>>();
        endpoint_ids.sort_unstable();
        endpoint_ids.dedup();
        for endpoint_id in endpoint_ids {
            for ((port, protocol), usage) in self.remote.snapshot(&endpoint_id).await {
                result.insert((endpoint_id.clone(), port, protocol), usage);
            }
        }
        result
    }
}

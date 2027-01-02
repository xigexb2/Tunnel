//! 有界扫描业务计数器，按传输路径区分总量和资源归属。

use super::{FlowKey, History, now_ms};
use anyhow::Result;
use std::{
    collections::BTreeMap,
    ops::Bound::{Excluded, Included, Unbounded},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tunnel_storage::history::{FlowBatch, Sample, flow_buckets};
use uuid::Uuid;

pub const FLOW_BATCH_DEVICES_DEFAULT: u16 = 256;
pub const FLOW_BATCH_DEVICES_MAX: u16 = 1024;

pub struct FlowCollection {
    /// 批次在数据库写入和日志确认之前由采集器独占持有。
    pub pending: Option<Arc<FlowBatch>>,
    scan: Option<FlowScan>,
    devices_per_batch: usize,
}

impl Default for FlowCollection {
    fn default() -> Self {
        Self {
            pending: None,
            scan: None,
            devices_per_batch: usize::from(FLOW_BATCH_DEVICES_DEFAULT),
        }
    }
}

struct FlowScan {
    after: Option<FlowKey>,
    through: FlowKey,
}

impl FlowCollection {
    pub fn set_batch_devices(&mut self, limit: u16) {
        self.devices_per_batch = usize::from(limit.clamp(1, FLOW_BATCH_DEVICES_MAX));
    }

    pub fn has_more(&self) -> bool {
        self.scan.is_some()
    }

    /// 续接上次未扫描完的窗口，持续新增的设备留给下一个窗口。
    pub async fn begin(&mut self, history: &History) {
        if self.scan.is_none() {
            let through = history
                .counters
                .read()
                .await
                .active
                .last_key_value()
                .map(|(device, _)| device.clone());
            if let Some(through) = through {
                self.scan = Some(FlowScan {
                    after: None,
                    through,
                });
            }
        }
    }

    pub async fn stage_next(&mut self, history: &History) -> Result<()> {
        let Some(scan) = self.scan.as_mut() else {
            return Ok(());
        };
        let mut counters = history.counters.write().await;
        let at = now_ms();
        let buckets = flow_buckets(at)?;
        let bounds = (
            scan.after.as_ref().map_or(Unbounded, Excluded),
            Included(&scan.through),
        );
        let mut page = counters.active.range::<FlowKey, _>(bounds);
        let mut collected = Vec::new();
        let mut unused = Vec::new();
        let mut last = None;
        for (key, traffic) in page.by_ref().take(self.devices_per_batch) {
            last = Some(key);
            // 交换前判定是否有使用者，确保不会在交换后丢弃连接最后写入的流量。
            if Arc::strong_count(traffic) == 1 {
                unused.push(key.clone());
            }
            let sample = Sample {
                up: take(&traffic.bytes_up),
                down: take(&traffic.bytes_down),
                datagrams_up: take(&traffic.datagrams_up),
                datagrams_down: take(&traffic.datagrams_down),
            };
            if !sample.is_empty() {
                collected.push((key.clone(), sample));
            }
        }
        let finished = page.next().is_none();
        scan.after = last.cloned();
        for key in unused {
            if let Some(traffic) = counters.active.remove(&key)
                && !key.endpoint.is_empty()
            {
                // 在同一把写锁下转存，避免概览恰好在回收时读取到下降或重复的累计值。
                let total = counters.retired_endpoints.entry(key.endpoint).or_default();
                super::add_endpoint_total(total, &traffic);
            }
        }
        drop(counters);

        if !collected.is_empty() {
            let mut samples = BTreeMap::<(String, String), Sample>::new();
            let mut attributed = BTreeMap::<(String, String, String), Sample>::new();
            for (key, sample) in collected {
                if !key.direct {
                    samples
                        .entry((key.owner.clone(), String::new()))
                        .or_default()
                        .add(sample);
                    samples
                        .entry((key.owner.clone(), key.device.clone()))
                        .or_default()
                        .add(sample);
                    attributed
                        .entry((key.owner.clone(), "node".to_owned(), "local".to_owned()))
                        .or_default()
                        .add(sample);
                }
                for (dimension, resource) in [
                    ("credential", format!("{}/{}", key.device, key.credential)),
                    ("mapping", key.mapping.clone()),
                ] {
                    attributed
                        .entry((key.owner.clone(), dimension.to_owned(), resource))
                        .or_default()
                        .add(sample);
                }
                if !key.endpoint.is_empty() {
                    attributed
                        .entry((
                            key.owner.clone(),
                            "endpoint".to_owned(),
                            key.endpoint.clone(),
                        ))
                        .or_default()
                        .add(sample);
                }
            }
            self.pending = Some(Arc::new(FlowBatch {
                id: Uuid::new_v4(),
                at,
                buckets,
                data: samples
                    .into_iter()
                    .map(|((owner, device), sample)| (owner, device, sample))
                    .collect(),
                attributed: attributed
                    .into_iter()
                    .map(|((owner, dimension, resource), sample)| {
                        (owner, dimension, resource, sample)
                    })
                    .collect(),
            }));
        }
        if finished {
            self.scan = None;
        }
        Ok(())
    }
}

fn take(counter: &AtomicU64) -> i64 {
    counter.swap(0, Ordering::Relaxed).min(i64::MAX as u64) as i64
}

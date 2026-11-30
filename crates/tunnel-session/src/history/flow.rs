//! 按稳定设备顺序分批交换计数器，积压保留在原计数器。

use super::{History, now_ms};
use anyhow::Result;
use std::{
    collections::HashMap,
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
    after: Option<String>,
    through: String,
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
                .devices
                .read()
                .await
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
        let devices = history.devices.read().await;
        let at = now_ms();
        let buckets = flow_buckets(at)?;
        let bounds = (
            scan.after.as_deref().map_or(Unbounded, Excluded),
            Included(scan.through.as_str()),
        );
        let mut page = devices.range::<str, _>(bounds);
        let mut accounts = HashMap::<String, Sample>::new();
        let mut samples = Vec::new();
        let mut last = None;
        for (device, (owner, traffic)) in page.by_ref().take(self.devices_per_batch) {
            last = Some(device);
            let sample = Sample {
                up: take(&traffic.bytes_up),
                down: take(&traffic.bytes_down),
                datagrams_up: take(&traffic.datagrams_up),
                datagrams_down: take(&traffic.datagrams_down),
            };
            if !sample.is_empty() {
                samples.push((owner.clone(), device.clone(), sample));
                accounts.entry(owner.clone()).or_default().add(sample);
            }
        }
        let finished = page.next().is_none();
        scan.after = last.cloned();
        drop(devices);

        if !samples.is_empty() {
            samples.extend(
                accounts
                    .into_iter()
                    .map(|(owner, sample)| (owner, String::new(), sample)),
            );
            // 各批次按相同顺序更新行，设备与账号汇总同事务提交。
            samples.sort_unstable_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
            self.pending = Some(Arc::new(FlowBatch {
                id: Uuid::new_v4(),
                at,
                buckets,
                data: samples,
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

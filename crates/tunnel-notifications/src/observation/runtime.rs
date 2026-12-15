//! 批量读取运维规则，使用有界单调时间窗观测真实工作连接和流量。

use super::{
    BATCH, event_record,
    resources::{Resources, Sampler},
};
use anyhow::Result;
use std::{
    collections::{HashMap, VecDeque},
    path::Path,
    time::Duration,
};
use tokio::time::Instant;
use tunnel_session::{State, notification_metrics::WorkCounters};
use tunnel_storage::notifications::MetricThreshold;

const EVENTS: [(&str, &str, &str, &str); 8] = [
    (
        "gateway_access_failure_rate",
        "业务工作连接失败率升高",
        "业务工作连接失败率恢复",
        "%",
    ),
    (
        "gateway_active_sessions",
        "网关活跃会话达到阈值",
        "网关活跃会话恢复",
        "个",
    ),
    (
        "gateway_traffic_rate",
        "网关中继速率达到阈值",
        "网关中继速率恢复",
        "KiB/s",
    ),
    (
        "relay_unavailable",
        "网关未能建立工作中继",
        "网关工作中继恢复",
        "次",
    ),
    (
        "gateway_traffic_volume",
        "网关中继流量达到阈值",
        "网关中继流量恢复",
        "MiB",
    ),
    (
        "gateway_cpu_usage",
        "网关 CPU 使用率达到阈值",
        "网关 CPU 使用率恢复",
        "%",
    ),
    (
        "gateway_memory_usage",
        "网关内存使用率达到阈值",
        "网关内存使用率恢复",
        "%",
    ),
    (
        "gateway_disk_usage",
        "网关数据盘使用率达到阈值",
        "网关数据盘使用率恢复",
        "%",
    ),
];

const MAX_SAMPLE_AGE: Duration = Duration::from_secs(315);
const MAX_SAMPLE_GAP: Duration = Duration::from_secs(10);

#[derive(Default)]
/// 保留有界样本、规则游标与缺样时点，用于判断连续有效时间窗
pub(super) struct Windows {
    cursors: [Option<String>; EVENTS.len()],
    samples: VecDeque<Sample>,
    resources: Sampler,
    continuous_since: i64,
    resource_invalid_at: [i64; 3],
    rule_invalid_at: HashMap<String, (Instant, i64)>,
}

struct Sample {
    at: Instant,
    work: WorkCounters,
    active: u64,
    bytes: u128,
    resources: Resources,
}

impl Windows {
    /// 为当前启用的规则共享一次采样，并推进对应的告警状态
    pub(super) async fn observe(&mut self, state: &State, data: &Path, now: i64) -> Result<()> {
        let mut pages = Vec::with_capacity(EVENTS.len());
        let mut sample_resources = [false; 3];
        let mut sample_runtime = false;
        for ((event, _, _, _), cursor) in EVENTS.iter().zip(&mut self.cursors) {
            let page = state
                .db
                .notification_rules_for_kind(event, cursor.as_deref(), BATCH)
                .await?;
            let scanning = cursor.is_some() || !page.is_empty();
            sample_runtime |= scanning;
            if let Some(index) = resource_index(event) {
                sample_resources[index] = scanning;
            }
            pages.push(page);
        }
        if !sample_runtime {
            self.resources.reset_cpu();
            self.samples.clear();
            self.rule_invalid_at.clear();
            return Ok(());
        }
        let resources = self.resources.sample(data, sample_resources).await;
        let metrics = state.runtime_metrics().await;
        let at = Instant::now();
        if self
            .samples
            .back()
            .is_some_and(|sample| at.duration_since(sample.at) > MAX_SAMPLE_GAP)
        {
            self.samples.clear();
        }
        if self.samples.is_empty() {
            self.continuous_since = now;
        }
        for (slot, value) in self.resource_invalid_at.iter_mut().zip(resources.values()) {
            if value.is_none() {
                *slot = now;
            }
        }
        self.rule_invalid_at
            .retain(|_, (invalid_at, _)| at.duration_since(*invalid_at) <= MAX_SAMPLE_AGE);
        self.prune(at);
        self.samples.push_back(Sample {
            at,
            work: state.notification_metrics.work(),
            active: metrics.active_sessions,
            bytes: u128::from(metrics.upload_bytes) + u128::from(metrics.download_bytes),
            resources,
        });
        for (index, ((event, fault, recovery, unit), page)) in EVENTS.iter().zip(pages).enumerate()
        {
            let last_page = page.len() < BATCH as usize;
            for rule in page {
                if let Some(policy) = &rule.policy.metric {
                    let Some(value) = self.value(event, policy) else {
                        self.rule_invalid_at.insert(rule.id.clone(), (at, now));
                        self.cursors[index] = Some(rule.id);
                        continue;
                    };
                    let mut observation = event_record(
                        &rule,
                        "gateway",
                        value >= policy.trigger,
                        now,
                        fault,
                        recovery,
                    );
                    let invalid_at = resource_index(event).map_or(self.continuous_since, |index| {
                        self.resource_invalid_at[index]
                    });
                    let rule_invalid_at = self
                        .rule_invalid_at
                        .get(&rule.id)
                        .map_or(0, |(_, utc)| *utc);
                    observation.continuous_since =
                        Some(self.continuous_since.max(invalid_at).max(rule_invalid_at));
                    observation.body = format!(
                        "{}。近 {} 秒观测值为 {} {}，触发阈值 {}，恢复阈值 {}。",
                        observation.title,
                        policy.window_secs,
                        value,
                        unit,
                        policy.trigger,
                        policy.recovery
                    );
                    state
                        .db
                        .observe_metric_alert(&rule, &observation, value as f64)
                        .await?;
                    self.rule_invalid_at.remove(&rule.id);
                }
                self.cursors[index] = Some(rule.id);
            }
            if last_page {
                self.cursors[index] = None;
            }
        }
        Ok(())
    }

    fn prune(&mut self, at: Instant) {
        // 五秒采样下保留目标窗口与一轮宽限，额外限制样本条数。
        while self.samples.len() >= 64
            || self
                .samples
                .front()
                .is_some_and(|sample| at.duration_since(sample.at) > MAX_SAMPLE_AGE)
        {
            self.samples.pop_front();
        }
    }

    // 用窗口开始前最近的样本作为基准，基准过旧时拒绝产出指标
    fn value(&self, event: &str, policy: &MetricThreshold) -> Option<u64> {
        let current = self.samples.back()?;
        let duration = Duration::from_secs(u64::from(policy.window_secs));
        let start = current.at.checked_sub(duration)?;
        let baseline_index = self.samples.iter().rposition(|sample| sample.at <= start)?;
        let baseline = &self.samples[baseline_index];
        let elapsed = current.at.duration_since(baseline.at);
        if elapsed > duration + MAX_SAMPLE_GAP {
            return None;
        }
        if let Some(index) = resource_index(event) {
            return self.resource_average(start, baseline_index, index);
        }
        match event {
            "gateway_access_failure_rate" => {
                let ready = current.work.ready.saturating_sub(baseline.work.ready);
                let failed = u128::from(
                    current
                        .work
                        .relay_failed
                        .saturating_sub(baseline.work.relay_failed),
                ) + u128::from(
                    current
                        .work
                        .target_failed
                        .saturating_sub(baseline.work.target_failed),
                );
                let total = u128::from(ready) + failed;
                (total >= u128::from(policy.min_samples)).then(|| (failed * 100 / total) as u64)
            }
            "gateway_active_sessions" => {
                let (sum, count) = self
                    .samples
                    .iter()
                    .skip_while(|sample| sample.at < baseline.at)
                    .fold((0_u128, 0_u128), |(sum, count), sample| {
                        (sum + u128::from(sample.active), count + 1)
                    });
                Some((sum / count) as u64)
            }
            "gateway_traffic_rate" => {
                let bytes = self.traffic_bytes(current, baseline_index, start)?;
                let rate = bytes * 1000 / duration.as_millis() / 1024;
                Some(rate.min(u128::from(u64::MAX)) as u64)
            }
            "gateway_traffic_volume" => {
                let mebibytes = self.traffic_bytes(current, baseline_index, start)? / (1024 * 1024);
                Some(mebibytes.min(u128::from(u64::MAX)) as u64)
            }
            "relay_unavailable" => Some(
                current
                    .work
                    .relay_failed
                    .saturating_sub(baseline.work.relay_failed),
            ),
            _ => None,
        }
    }

    fn traffic_bytes(
        &self,
        current: &Sample,
        baseline_index: usize,
        start: Instant,
    ) -> Option<u128> {
        let baseline = &self.samples[baseline_index];
        let next = self.samples.get(baseline_index + 1)?;
        let first_interval = next.at.duration_since(baseline.at).as_nanos();
        let overlap = next.at.duration_since(start).as_nanos();
        // 累计计数只提供采样时刻的值，跨过窗口起点的一段按时间比例计入。
        let partial = next.bytes.checked_sub(baseline.bytes)? * overlap / first_interval;
        Some(current.bytes.checked_sub(next.bytes)? + partial)
    }

    fn resource_average(&self, start: Instant, baseline_index: usize, index: usize) -> Option<u64> {
        let mut previous = start;
        let mut total = 0_u128;
        let mut weight = 0_u128;
        for sample in self.samples.iter().skip(baseline_index + 1) {
            let elapsed = sample.at.duration_since(previous).as_nanos();
            total += u128::from(sample.resources.values()[index]?) * elapsed;
            weight += elapsed;
            previous = sample.at;
        }
        u64::try_from(total.checked_div(weight)?).ok()
    }
}

fn resource_index(event: &str) -> Option<usize> {
    match event {
        "gateway_cpu_usage" => Some(0),
        "gateway_memory_usage" => Some(1),
        "gateway_disk_usage" => Some(2),
        _ => None,
    }
}

//! 批量读取运维规则，使用有界单调时间窗观测真实工作连接和流量。

use super::{BATCH, event_record};
use anyhow::Result;
use std::{collections::VecDeque, time::Duration};
use tokio::time::Instant;
use tunnel_session::{State, notification_metrics::WorkCounters};
use tunnel_storage::notifications::MetricThreshold;

const EVENTS: [(&str, &str, &str, &str); 4] = [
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
];

#[derive(Default)]
pub(super) struct Windows {
    cursors: [Option<String>; EVENTS.len()],
    samples: VecDeque<Sample>,
}

struct Sample {
    at: Instant,
    work: WorkCounters,
    active: u64,
    bytes: u128,
}

impl Windows {
    pub(super) async fn observe(&mut self, state: &State, now: i64) -> Result<()> {
        let mut pages = Vec::with_capacity(EVENTS.len());
        for ((event, _, _, _), cursor) in EVENTS.iter().zip(&mut self.cursors) {
            let page = state
                .db
                .notification_rules_for_kind(event, cursor.as_deref(), BATCH)
                .await?;
            if page.is_empty() {
                *cursor = None;
            }
            pages.push(page);
        }
        if pages.iter().all(Vec::is_empty) {
            // 分页扫到末尾时可能空一轮，保留最近窗口直到旧样本自然过期。
            self.prune(Instant::now());
            return Ok(());
        }
        let metrics = state.runtime_metrics().await;
        let at = Instant::now();
        self.prune(at);
        self.samples.push_back(Sample {
            at,
            work: state.notification_metrics.work(),
            active: metrics.active_sessions,
            bytes: u128::from(metrics.upload_bytes) + u128::from(metrics.download_bytes),
        });
        for (index, ((event, fault, recovery, unit), page)) in EVENTS.iter().zip(pages).enumerate()
        {
            for rule in page {
                if let Some(policy) = &rule.policy.metric
                    && let Some(value) = self.value(event, policy)
                {
                    let mut observation = event_record(
                        &rule,
                        "gateway",
                        value >= policy.trigger,
                        now,
                        fault,
                        recovery,
                    );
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
                        .observe_metric_alert(&rule, &observation, value)
                        .await?;
                }
                self.cursors[index] = Some(rule.id);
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
                .is_some_and(|sample| at.duration_since(sample.at) > Duration::from_secs(315))
        {
            self.samples.pop_front();
        }
    }

    fn value(&self, event: &str, policy: &MetricThreshold) -> Option<u64> {
        let current = self.samples.back()?;
        let duration = Duration::from_secs(u64::from(policy.window_secs));
        let baseline = self
            .samples
            .iter()
            .rev()
            .find(|sample| current.at.duration_since(sample.at) >= duration)?;
        let elapsed = current.at.duration_since(baseline.at);
        if elapsed > duration + Duration::from_secs(10) {
            return None;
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
                let rate = current.bytes.saturating_sub(baseline.bytes) * 1000
                    / elapsed.as_millis()
                    / 1024;
                Some(rate.min(u128::from(u64::MAX)) as u64)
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
}

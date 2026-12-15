//! 按客户端分别评估当前控制会话的真实样本，不把重复轮询或未采集的指标计入窗口。

use super::{BATCH, Cursor, event_record};
use anyhow::Result;
use std::collections::HashMap;
use tunnel_protocol::device_resources::{Report, Scope};
use tunnel_session::{ResourceSample, State, history::now_ms};
use tunnel_storage::notifications::{AlertRule, MetricThreshold};

const EVENTS: [&str; 3] = [
    "client_cpu_usage",
    "client_memory_usage",
    "client_disk_usage",
];
const FRESH_MS: i64 = 45_000;

#[derive(Default)]
pub(super) struct Windows {
    cursors: [Cursor; 3],
    // 每轮每类只读取一页，保留至多一个有效期的处理位置。
    processed: HashMap<(String, String), (i64, i64)>,
}

impl Windows {
    pub(super) async fn observe(&mut self, state: &State) -> Result<()> {
        let now = now_ms();
        self.processed
            .retain(|_, (_, at)| (0..=FRESH_MS).contains(&now.saturating_sub(*at)));
        for (index, event) in EVENTS.into_iter().enumerate() {
            self.observe_page(state, index, event).await?;
        }
        Ok(())
    }

    async fn observe_page(&mut self, state: &State, index: usize, event: &str) -> Result<()> {
        let cursor = &mut self.cursors[index];
        let resuming = cursor.unfinished.is_some();
        let rules = cursor.rules(state, event).await?;
        let last_page = !resuming && rules.len() < BATCH as usize;
        let mut remaining = BATCH;
        for rule in rules {
            cursor.unfinished = Some(rule.clone());
            let devices = state
                .db
                .notification_devices(
                    &rule.owner,
                    rule.resource.as_deref(),
                    cursor.after_resource.as_deref(),
                    remaining,
                )
                .await?;
            for device in devices {
                let samples = state.device_resources(&device.id).await;
                if let Some(last) = samples.last() {
                    let key = (rule.id.clone(), device.id.clone());
                    let version = (rule.revision, last.received_at_ms);
                    if self.processed.get(&key) != Some(&version) {
                        observe_device(state, &rule, &device.id, &samples).await?;
                        // 写入成功才推进，临时数据库错误允许下一轮重试当前设备。
                        self.processed.insert(key, version);
                    }
                }
                cursor.after_resource = Some(device.id);
                remaining -= 1;
            }
            if remaining == 0 {
                return Ok(());
            }
            cursor.finish(rule);
        }
        if last_page {
            *cursor = Cursor::default();
        }
        Ok(())
    }
}

async fn observe_device(
    state: &State,
    rule: &AlertRule,
    device: &str,
    samples: &[ResourceSample],
) -> Result<()> {
    let Some(policy) = rule.policy.metric.as_ref() else {
        return Ok(());
    };
    let now = now_ms();
    let Some(reading) = average(&rule.event_type, samples, policy, now) else {
        return Ok(());
    };
    let active = reading.value >= policy.trigger as f64;
    let mut observation = event_record(
        rule,
        device,
        active,
        reading.at_ms / 1000,
        &format!("客户端{}使用率告警", reading.metric),
        &format!("客户端{}使用率已恢复正常", reading.metric),
    );
    observation.continuous_since = Some(reading.since_ms / 1000);
    observation.body = format!(
        "近 {} 秒内 {} 次有效采样，{}{}平均使用率为 {:.2}%，触发阈值 {}%，恢复阈值 {}%。",
        policy.window_secs,
        reading.count,
        reading.scope,
        reading.metric,
        reading.value,
        policy.trigger,
        policy.recovery
    );
    state
        .db
        .observe_metric_alert(rule, &observation, reading.value)
        .await
}

struct Reading {
    metric: &'static str,
    scope: &'static str,
    at_ms: i64,
    since_ms: i64,
    count: u32,
    value: f64,
}

fn average(
    event: &str,
    samples: &[ResourceSample],
    policy: &MetricThreshold,
    now: i64,
) -> Option<Reading> {
    let latest = samples.last()?;
    let at_ms = latest.received_at_ms;
    let (metric, scope, _) = percentage(event, &latest.report)?;
    // 同一报告只处理一次，均值窗口须与报告时间一致，避免轮询延迟挤掉窗口首个样本。
    let window_ms = i64::from(policy.window_secs) * 1000;
    let start = at_ms.saturating_sub(window_ms);
    let mut sum = 0.0;
    let mut count = 0;
    let mut since_ms = at_ms;
    let age = now.saturating_sub(at_ms);
    if !(0..=FRESH_MS).contains(&age) || age >= window_ms {
        return None;
    }
    for sample in samples.iter().rev() {
        let Some((_, source, value)) = percentage(event, &sample.report) else {
            break;
        };
        // 更换采样口径或断档后重新计算，避免把主机使用率混入容器配额。
        if source != scope || since_ms.saturating_sub(sample.received_at_ms) > FRESH_MS {
            break;
        }
        since_ms = sample.received_at_ms;
        if since_ms > start {
            sum += value;
            count += 1;
        }
    }
    if count < policy.min_samples.max(1) {
        return None;
    }
    let scope = match scope {
        Scope::Host => "主机",
        Scope::Cgroup => "容器",
        Scope::Unknown => "",
    };
    Some(Reading {
        metric,
        scope,
        at_ms,
        since_ms,
        count,
        value: sum / f64::from(count),
    })
}

fn percentage(event: &str, report: &Report) -> Option<(&'static str, Scope, f64)> {
    let (metric, scope, value) = match event {
        "client_cpu_usage" => ("CPU", report.cpu_scope, f64::from(report.cpu_percent?)),
        "client_memory_usage" => (
            "内存",
            report.memory_scope,
            ratio(report.memory_used_bytes?, report.memory_total_bytes?)?,
        ),
        "client_disk_usage" => (
            "工作目录所在磁盘",
            Scope::Unknown,
            ratio(report.disk_used_bytes?, report.disk_total_bytes?)?,
        ),
        _ => return None,
    };
    (0.0..=100.0)
        .contains(&value)
        .then_some((metric, scope, value))
}

fn ratio(used: u64, total: u64) -> Option<f64> {
    (total > 0 && used <= total).then(|| used as f64 * 100.0 / total as f64)
}

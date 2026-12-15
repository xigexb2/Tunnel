//! 每个控制代次只保留最近一段连续的资源样本，不落库、不跨会话继承。

use crate::{Control, State, history::now_ms};
use serde::Serialize;
use std::{collections::VecDeque, time::Duration};
use tokio::time::Instant;
use tunnel_protocol::device_resources::Report;
use uuid::Uuid;

/// 客户端每 15 秒采样一次，保留最近 120 次以供告警窗口读取。
const MAX_SAMPLES: usize = 120;
/// 连续三个采样周期没有新数据，超过此期限即视为缺测。
const MAX_GAP: Duration = Duration::from_secs(45);

/// 时间和设备归属由已认证的网关控制连接确定。
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct ResourceSample {
    /// 网关收到报告时的 Unix 毫秒时间戳。
    pub received_at_ms: i64,
    #[serde(flatten)]
    pub report: Report,
}

/// 与控制连接共用索引锁，未收到样本的连接不分配队列存储。
#[derive(Default)]
pub struct ResourceWindow {
    samples: VecDeque<ResourceSample>,
    last_received: Option<Instant>,
}

impl ResourceWindow {
    /// 单调时钟判断超时，系统时钟回拨或跨过休眠间隔时也不能串联两段样本。
    fn fresh(&self, instant: Instant, timestamp: i64) -> bool {
        self.last_received
            .is_some_and(|last| instant.saturating_duration_since(last) <= MAX_GAP)
            && self.samples.back().is_some_and(|sample| {
                (0..=MAX_GAP.as_millis() as i64)
                    .contains(&timestamp.saturating_sub(sample.received_at_ms))
            })
    }

    /// 先淘汰再追加，队列达到上限后不会因临时多一项而扩容。
    fn push(&mut self, instant: Instant, sample: ResourceSample) {
        if !self.fresh(instant, sample.received_at_ms) {
            self.samples.clear();
        } else if self.samples.len() == MAX_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
        self.last_received = Some(instant);
    }
}

impl Control {
    /// 列表快照可在持有控制索引锁时直接读取，避免逐台复制整个历史窗口。
    pub fn latest_device_resources(&self) -> Option<ResourceSample> {
        let latest = self.resources.samples.back()?;
        let now = Instant::now();
        if !self.managed
            || self.commands.is_closed()
            || self
                .heartbeat
                .as_ref()
                .is_some_and(|beat| now >= beat.read_deadline())
            || !self.resources.fresh(now, now_ms())
        {
            return None;
        }
        Some(*latest)
    }
}

impl State {
    /// 在同一临界区核对代次并更新样本，旧连接迟到的上报不会落到新连接。
    pub async fn record_device_resources(&self, device: &str, generation: Uuid, report: Report) {
        let instant = Instant::now();
        let received_at_ms = now_ms();
        if report.validate().is_err() {
            return;
        }
        let mut controls = self.controls.lock().await;
        if let Some(control) = controls.get_mut(device)
            && control.managed
            && control.generation == generation
            && !control.commands.is_closed()
        {
            control.resources.push(
                instant,
                ResourceSample {
                    received_at_ms,
                    report,
                },
            );
        }
    }

    /// 单设备预览只返回本次连接最新的有效报告。
    pub async fn latest_device_resources(&self, device: &str) -> Option<ResourceSample> {
        self.controls
            .lock()
            .await
            .get(device)?
            .latest_device_resources()
    }

    /// 按接收顺序返回当前连续窗口，过期或已断开的设备不提供历史样本。
    pub async fn device_resources(&self, device: &str) -> Vec<ResourceSample> {
        let controls = self.controls.lock().await;
        let Some(control) = controls.get(device) else {
            return Vec::new();
        };
        if control.latest_device_resources().is_none() {
            return Vec::new();
        }
        control.resources.samples.iter().copied().collect()
    }
}

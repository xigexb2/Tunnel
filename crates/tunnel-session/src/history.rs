//! 历史采样与审计缓冲不在转发热路径借用共享异步锁。

use super::Traffic;
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::RwLock;
use tunnel_storage::history::{AuditRow, FlowBatch, Sample, TrafficSample};
use uuid::Uuid;

const AUDIT_CAP: usize = 4096;
type DeviceTraffic = HashMap<String, (String, Arc<Traffic>)>;

#[derive(Default)]
pub struct History {
    devices: RwLock<DeviceTraffic>,
    events: Mutex<VecDeque<AuditRow>>,
    pub jobs: tokio::sync::Mutex<()>,
    pub pending_flow: tokio::sync::Mutex<Option<Arc<FlowBatch>>>,
    pub pending_audit: tokio::sync::Mutex<Vec<AuditRow>>,
    pub audit_dropped: AtomicU64,
}

impl History {
    /// 设备身份轮换保留同一个逻辑设备的计量索引。
    pub async fn device_traffic(&self, owner: &str, id: &str) -> Arc<Traffic> {
        if let Some((_, traffic)) = self.devices.read().await.get(id) {
            return traffic.clone();
        }
        self.devices
            .write()
            .await
            .entry(id.to_owned())
            .or_insert_with(|| (owner.to_owned(), Arc::default()))
            .1
            .clone()
    }

    pub async fn take_samples(&self) -> Vec<TrafficSample> {
        let devices = self.devices.read().await;
        let mut accounts = HashMap::<String, Sample>::new();
        let mut samples = Vec::new();
        for (device, (owner, traffic)) in devices.iter() {
            let read = |counter: &std::sync::atomic::AtomicU64| {
                counter.swap(0, Ordering::Relaxed).min(i64::MAX as u64) as i64
            };
            let sample = Sample {
                up: read(&traffic.bytes_up),
                down: read(&traffic.bytes_down),
                datagrams_up: read(&traffic.datagrams_up),
                datagrams_down: read(&traffic.datagrams_down),
            };
            if !sample.is_empty() {
                samples.push((owner.clone(), device.clone(), sample));
                accounts.entry(owner.clone()).or_default().add(sample);
            }
        }
        samples.extend(
            accounts
                .into_iter()
                .map(|(owner, sample)| (owner, String::new(), sample)),
        );
        // 稳定事务更新顺序，避免并发写入锁住不同数据库记录。
        samples.sort_unstable_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        samples
    }

    pub fn login(&self, username: &str, owner: &str, peer: SocketAddr, reason: &'static str) {
        // 只保留与账号字段匹配的输入，避免控制字符或任意文本进入审计。
        let subject: String = username
            .chars()
            .filter(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
            })
            .take(96)
            .collect();
        self.push(AuditRow {
            happened_at: now_ms(),
            id: Uuid::new_v4().to_string(),
            category: "login".into(),
            owner: owner.into(),
            subject,
            source_addr: peer.ip().to_string(),
            action: if reason == "authenticated" {
                "success"
            } else {
                "failure"
            }
            .into(),
            reason: reason.into(),
            generation: String::new(),
            protocol_version: String::new(),
        });
    }

    pub fn operation(
        &self,
        owner: &str,
        subject: &str,
        action: &'static str,
        reason: &'static str,
    ) {
        self.push(AuditRow {
            happened_at: now_ms(),
            id: Uuid::new_v4().to_string(),
            category: "operation".into(),
            owner: owner.into(),
            subject: subject.chars().take(96).collect(),
            source_addr: String::new(),
            action: action.into(),
            reason: reason.into(),
            generation: String::new(),
            protocol_version: String::new(),
        });
    }

    pub fn connection(
        &self,
        owner: String,
        device: String,
        source: SocketAddr,
        generation: Uuid,
        protocol_version: &'static str,
    ) -> ConnectionAudit<'_> {
        let event = AuditRow {
            happened_at: now_ms(),
            id: Uuid::new_v4().to_string(),
            category: "connection".into(),
            owner,
            subject: device,
            source_addr: source.to_string(),
            action: "connect".into(),
            reason: "authenticated".into(),
            generation: generation.to_string(),
            protocol_version: protocol_version.into(),
        };
        let close = AuditRow {
            id: Uuid::new_v4().to_string(),
            action: "disconnect".into(),
            reason: "service_stopped".into(),
            ..event.clone()
        };
        self.push(event);
        ConnectionAudit {
            history: self,
            close: Some(close),
        }
    }

    fn push(&self, event: AuditRow) {
        let mut events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        if events.len() < AUDIT_CAP {
            events.push_back(event);
        } else {
            self.audit_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn take_audit(&self) -> Vec<AuditRow> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
            .collect()
    }
}

pub struct ConnectionAudit<'a> {
    history: &'a History,
    close: Option<AuditRow>,
}

impl ConnectionAudit<'_> {
    pub fn reason(&mut self, reason: &'static str) {
        if let Some(close) = &mut self.close {
            close.reason = reason.into();
        }
    }
}

impl Drop for ConnectionAudit<'_> {
    fn drop(&mut self) {
        if let Some(mut close) = self.close.take() {
            close.happened_at = now_ms();
            self.history.push(close);
        }
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

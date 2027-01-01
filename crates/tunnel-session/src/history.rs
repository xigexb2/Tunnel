//! 历史采样与审计缓冲不在转发热路径借用共享异步锁。

use super::Traffic;
use std::{
    collections::{BTreeMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::RwLock;
use tunnel_storage::history::AuditRow;
use uuid::Uuid;

mod flow;
pub use flow::{FLOW_BATCH_DEVICES_DEFAULT, FLOW_BATCH_DEVICES_MAX, FlowCollection};

const AUDIT_CAP: usize = 4096;
#[derive(Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct FlowKey {
    owner: String,
    device: String,
    credential: i64,
    mapping: String,
    /// 公网入口所属端点，空值表示服务端或未指定入口。
    endpoint: String,
}

#[derive(Default)]
pub struct History {
    counters: RwLock<BTreeMap<FlowKey, Arc<Traffic>>>,
    events: Mutex<VecDeque<AuditRow>>,
    pub jobs: tokio::sync::Mutex<()>,
    pub flow: tokio::sync::Mutex<FlowCollection>,
    pub pending_audit: tokio::sync::Mutex<Vec<AuditRow>>,
    pub audit_dropped: AtomicU64,
    pub flow_pending_at_ms: AtomicI64,
    pub flow_scan_started_at_ms: AtomicI64,
    pub flow_scan_completed_at_ms: AtomicI64,
    pub retention_pending: AtomicBool,
}

impl History {
    /// 使用本次工作连接已经认证的凭据代次，存量连接继续归入原凭据。
    pub async fn relay_traffic(
        &self,
        owner: &str,
        device: &str,
        credential: i64,
        mapping: &str,
    ) -> Arc<Traffic> {
        self.relay_traffic_at(owner, device, credential, mapping, None)
            .await
    }

    /// 记录指定端点入口的流量。端点编号来自服务端已校验的公网路由配置。
    pub async fn relay_traffic_at(
        &self,
        owner: &str,
        device: &str,
        credential: i64,
        mapping: &str,
        endpoint: Option<&str>,
    ) -> Arc<Traffic> {
        let key = FlowKey {
            owner: owner.to_owned(),
            device: device.to_owned(),
            credential,
            mapping: mapping.to_owned(),
            endpoint: endpoint.unwrap_or_default().to_owned(),
        };
        if let Some(traffic) = self.counters.read().await.get(&key) {
            return traffic.clone();
        }
        self.counters.write().await.entry(key).or_default().clone()
    }

    pub fn login(&self, username: &str, owner: &str, client: IpAddr, reason: &'static str) {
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
            source_addr: client.to_string(),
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
        self.operation_with_source(owner, subject, action, reason, None);
    }

    /// 记录管理写请求，来源地址由管理入口的来源识别中间件提供。
    pub fn operation_with_source(
        &self,
        owner: &str,
        subject: &str,
        action: &str,
        reason: &str,
        source: Option<IpAddr>,
    ) {
        self.push(AuditRow {
            happened_at: now_ms(),
            id: Uuid::new_v4().to_string(),
            category: "operation".into(),
            owner: owner.into(),
            subject: subject.chars().take(96).collect(),
            source_addr: source.map_or_else(String::new, |ip| ip.to_string()),
            action: action.chars().take(64).collect(),
            reason: reason.chars().take(48).collect(),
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
            crate::metrics::communication::disconnected_for(&close.reason);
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

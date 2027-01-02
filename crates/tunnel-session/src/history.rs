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
    /// 直连的账号和客户端时间桶由直连流水结算，此处只采集资源归属。
    direct: bool,
}

#[derive(Default)]
struct FlowCounters {
    active: BTreeMap<FlowKey, Arc<Traffic>>,
    /// 已回收计数器的累计值只保留端点维度，不保留过期凭据或已删除业务的明细。
    retired_endpoints: BTreeMap<String, (u64, u64)>,
}

fn add_endpoint_total(total: &mut (u64, u64), traffic: &Traffic) {
    total.0 = total
        .0
        .saturating_add(traffic.lifetime_bytes_up.load(Ordering::Relaxed));
    total.1 = total
        .1
        .saturating_add(traffic.lifetime_bytes_down.load(Ordering::Relaxed));
}

#[derive(Default)]
pub struct History {
    counters: RwLock<FlowCounters>,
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
        self.counter(FlowKey {
            owner: owner.to_owned(),
            device: device.to_owned(),
            credential,
            mapping: mapping.to_owned(),
            endpoint: endpoint.unwrap_or_default().to_owned(),
            direct: false,
        })
        .await
    }

    /// 直连只汇总映射、提供端凭据和端点，不能计入服务端的中继流量。
    pub async fn direct_traffic_at(
        &self,
        owner: &str,
        device: &str,
        credential: i64,
        mapping: &str,
        endpoint: &str,
    ) -> Arc<Traffic> {
        self.counter(FlowKey {
            owner: owner.to_owned(),
            device: device.to_owned(),
            credential,
            mapping: mapping.to_owned(),
            endpoint: endpoint.to_owned(),
            direct: true,
        })
        .await
    }

    async fn counter(&self, key: FlowKey) -> Arc<Traffic> {
        if let Some(traffic) = self.counters.read().await.active.get(&key) {
            return traffic.clone();
        }
        self.counters
            .write()
            .await
            .active
            .entry(key)
            .or_default()
            .clone()
    }

    /// 返回当前进程中按 Endpoint 归属的真实数据面累计字节。
    ///
    /// 只有已进入转发热路径的计数器才会出现在这里，配置数量和连接数量不会
    /// 被当作流量。调用方仍需使用当前登记表过滤 Endpoint 编号，避免历史残留
    /// 或异常输入污染运行概览。
    pub async fn endpoint_traffic_snapshot(&self) -> Vec<(String, u64, u64)> {
        let counters = self.counters.read().await;
        let mut totals = counters.retired_endpoints.clone();
        for (key, traffic) in &counters.active {
            if !key.endpoint.is_empty() {
                add_endpoint_total(totals.entry(key.endpoint.clone()).or_default(), traffic);
            }
        }
        totals
            .into_iter()
            .map(|(id, (up, down))| (id, up, down))
            .collect()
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

#[cfg(test)]
mod tests {
    use super::History;
    #[tokio::test]
    async fn endpoint_traffic_snapshot_ignores_server_counters() {
        let history = History::default();
        let endpoint = history
            .relay_traffic_at("owner", "client", 1, "mapping", Some("endpoint-a"))
            .await;
        endpoint.record_bytes(17, true, false);
        endpoint.record_bytes(23, false, false);
        let server = history.relay_traffic("owner", "client", 1, "mapping").await;
        server.record_bytes(100, true, false);

        assert_eq!(
            history.endpoint_traffic_snapshot().await,
            vec![("endpoint-a".to_owned(), 17, 23)]
        );
    }
}

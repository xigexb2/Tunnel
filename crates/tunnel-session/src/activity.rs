//! 连接活动采集契约，网关只提交事件，不在转发热路径执行持久化。

use serde::Serialize;
use std::{net::SocketAddr, sync::Arc};
use uuid::Uuid;

use crate::{ActiveLinkKind, EndpointRouteMode, RelayProtocol};

/// 连接活动所处阶段。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityPhase {
    Opened,
    Established,
    /// 数据面确认了 Endpoint 到客户端的实际路径。
    RouteSelected,
    Blocked,
    Closed,
}

/// 网关提交给持久化层的连接活动事件。
#[derive(Clone, Debug, Serialize)]
pub struct ActivityEvent {
    pub id: Uuid,
    pub phase: ActivityPhase,
    pub owner: String,
    pub path: String,
    pub kind: ActiveLinkKind,
    pub transport: Option<RelayProtocol>,
    pub peer: Option<SocketAddr>,
    pub provider: Option<String>,
    pub visitor: Option<String>,
    pub target: Option<String>,
    pub public_route: bool,
    /// 承担公网入口的 Endpoint 编号，未选择 Endpoint 时为空。
    pub endpoint_id: Option<String>,
    /// Endpoint 上实际承载的监听地址或路径。
    pub endpoint_path: Option<String>,
    /// Endpoint 到客户端的实际路径，仅由数据面协商完成后上报。
    pub route_mode: Option<EndpointRouteMode>,
    pub happened_at_ms: i64,
    pub started_at_ms: i64,
    pub established_at_ms: Option<i64>,
    pub disconnected_at_ms: Option<i64>,
    pub duration_ms: Option<u64>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub datagrams_up: u64,
    pub datagrams_down: u64,
    pub security_action: Option<String>,
    pub security_rule: Option<String>,
    pub close_reason: Option<String>,
}

/// 连接活动接收端。实现方应快速入队，避免阻塞网络任务。
pub trait ActivityRecorder: Send + Sync {
    fn record(&self, event: ActivityEvent);
}

/// 默认丢弃记录器，保证未配置持久化时网关行为不变。
#[derive(Default)]
pub struct NoopActivityRecorder;

impl ActivityRecorder for NoopActivityRecorder {
    fn record(&self, _event: ActivityEvent) {}
}

pub(crate) fn noop() -> Arc<dyn ActivityRecorder> {
    Arc::new(NoopActivityRecorder)
}

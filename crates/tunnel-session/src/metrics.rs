//! 进程内运行统计汇总，不读取持久化报表

pub mod communication;
mod relay;
mod work;

pub use relay::{RelayWorkMetrics, RelayWorkPermit, RelayWorkSnapshot};

pub use work::{ProviderLatency, WORK_WAIT_BUCKETS_MS, WorkMetrics, WorkSample, WorkSnapshot};

use super::State;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;

/// 网关级快照，仅保留固定数量的指标，不暴露租户或映射标识
#[derive(Default)]
pub struct RuntimeMetrics {
    /// 当前有控制连接的设备数量
    pub online_devices: usize,
    /// 当前在线且已确认至少一条映射配置的设备数量
    pub online_providers: usize,
    /// 当前已登记且可领取的工作票据数量
    pub pending_work: usize,
    /// 仍在运行态索引中的映射数量
    pub observed_routes: usize,
    /// 当前由网关处理的业务会话数量
    pub active_sessions: u64,
    /// 当前由网关处理的 UDP 会话数量
    pub active_udp_sessions: u64,
    /// 网关进程启动后累计转发的上行字节
    pub upload_bytes: u64,
    /// 网关进程启动后累计转发的下行字节
    pub download_bytes: u64,
    /// 网关进程启动后累计转发的上行数据报
    pub upload_datagrams: u64,
    /// 网关进程启动后累计转发的下行数据报
    pub download_datagrams: u64,
    /// 审计缓冲区达到容量后累计丢弃的事件
    pub dropped_audit_events: u64,
    /// 已登记的 Endpoint 节点总数，包含启用和停用节点。
    pub endpoint_total: usize,
    /// 当前通过已认证控制连接在线的 Endpoint 数量。
    pub endpoint_online: usize,
    /// 已启用但当前离线的 Endpoint 数量。
    pub endpoint_offline: usize,
    /// 已停用的 Endpoint 数量。
    pub endpoint_disabled: usize,
    /// Endpoint 数据面独立计量的上行字节。
    pub endpoint_upload_bytes: u64,
    /// Endpoint 数据面独立计量的下行字节。
    pub endpoint_download_bytes: u64,
    /// Endpoint 独立流量计量是否已经接入真实数据面。
    pub endpoint_traffic_available: bool,
}

impl State {
    /// 短暂借用各运行态索引，分别记录抓取时的快照
    pub async fn runtime_metrics(&self) -> RuntimeMetrics {
        let compatible = self.compat_online.snapshot();
        let (online_devices, online_providers, endpoint_control_ids) = {
            let controls = self.controls.lock().await;
            let providers = controls
                .values()
                .filter(|control| {
                    control
                        .mapping_assignments
                        .as_ref()
                        .is_some_and(|items| !items.is_empty())
                })
                .count();
            let additional = compatible
                .iter()
                .filter(|id| !controls.contains_key(*id))
                .count();
            // 只记录声明 Endpoint 角色的控制连接身份，后续还要与登记表逐一匹配。
            // 不能仅按 profile 计数，否则任意自声明连接都会污染运行概览。
            let endpoint_control_ids = controls
                .iter()
                .filter_map(|(device, control)| {
                    control
                        .profile
                        .as_deref()
                        .is_some_and(tunnel_protocol::device_profile::DeviceProfile::is_endpoint)
                        .then(|| device.clone())
                })
                .collect::<HashSet<_>>();
            (controls.len() + additional, providers, endpoint_control_ids)
        };
        let endpoint_nodes = self.db.endpoint_nodes().await.ok().unwrap_or_default();
        let endpoint_total = endpoint_nodes.len();
        let endpoint_disabled = endpoint_nodes.iter().filter(|node| !node.enabled).count();
        // 在线连接必须命中登记 ID、启用状态、Endpoint 角色和最近心跳，
        // 避免半断控制连接继续污染运行概览。
        let mut endpoint_online = 0;
        for node in &endpoint_nodes {
            if node.enabled
                && endpoint_control_ids.contains(&node.id)
                && matches!(
                    self.device_presence(&node.id).await,
                    super::DevicePresence::Connected(_)
                )
            {
                endpoint_online += 1;
            }
        }
        let endpoint_offline = endpoint_total
            .saturating_sub(endpoint_disabled)
            .saturating_sub(endpoint_online);
        let pending_work = self.pending().len();
        let mut metrics = RuntimeMetrics {
            online_devices,
            online_providers,
            pending_work,
            endpoint_total,
            endpoint_online,
            endpoint_offline,
            endpoint_disabled,
            dropped_audit_events: self.history.audit_dropped.load(Ordering::Relaxed),
            ..RuntimeMetrics::default()
        };
        let registered_endpoint_ids = endpoint_nodes
            .iter()
            .map(|node| node.id.as_str())
            .collect::<HashSet<_>>();
        let mut endpoint_bytes = HashMap::<String, (u64, u64)>::new();
        for (endpoint, up, down) in self.history.endpoint_traffic_snapshot().await {
            if !registered_endpoint_ids.contains(endpoint.as_str()) {
                continue;
            }
            let entry = endpoint_bytes.entry(endpoint).or_default();
            entry.0 = entry.0.saturating_add(up);
            entry.1 = entry.1.saturating_add(down);
        }
        for (up, down) in endpoint_bytes.values() {
            metrics.endpoint_upload_bytes = metrics.endpoint_upload_bytes.saturating_add(*up);
            metrics.endpoint_download_bytes = metrics.endpoint_download_bytes.saturating_add(*down);
        }
        metrics.endpoint_traffic_available = !endpoint_bytes.is_empty();
        {
            let routes = self.routes.lock().await;
            for by_path in routes.values() {
                metrics.observed_routes += by_path.len();
                for route in by_path.values() {
                    metrics.active_sessions = metrics
                        .active_sessions
                        .saturating_add(route.traffic.active.load(Ordering::Relaxed))
                        .saturating_add(route.traffic.p2p.snapshot().active);
                }
            }
        }
        // 账号计数器在映射删除后仍保留，累计指标不会随映射生命周期重置
        for traffic in self.account_traffic.read().await.values() {
            metrics.active_udp_sessions = metrics
                .active_udp_sessions
                .saturating_add(traffic.udp_active.load(Ordering::Relaxed));
            metrics.upload_bytes = metrics
                .upload_bytes
                .saturating_add(traffic.bytes_up.load(Ordering::Relaxed));
            metrics.download_bytes = metrics
                .download_bytes
                .saturating_add(traffic.bytes_down.load(Ordering::Relaxed));
            metrics.upload_datagrams = metrics
                .upload_datagrams
                .saturating_add(traffic.datagrams_up.load(Ordering::Relaxed));
            metrics.download_datagrams = metrics
                .download_datagrams
                .saturating_add(traffic.datagrams_down.load(Ordering::Relaxed));
        }
        metrics
    }
}

//! 进程内运行统计汇总，不读取持久化报表

pub mod communication;
mod relay;
mod work;

pub use relay::{RelayWorkMetrics, RelayWorkPermit, RelayWorkSnapshot};

pub use work::{ProviderLatency, WORK_WAIT_BUCKETS_MS, WorkMetrics, WorkSample, WorkSnapshot};

use super::State;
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
        let (online_devices, online_providers, endpoint_online) = {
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
            let endpoint_online = controls
                .values()
                .filter(|control| {
                    control
                        .profile
                        .as_deref()
                        .is_some_and(tunnel_protocol::device_profile::DeviceProfile::is_endpoint)
                })
                .count();
            (controls.len() + additional, providers, endpoint_online)
        };
        let (endpoint_total, endpoint_disabled) = self
            .db
            .endpoint_nodes()
            .await
            .ok()
            .map(|nodes| {
                let disabled = nodes.iter().filter(|node| !node.enabled).count();
                (nodes.len(), disabled)
            })
            .unwrap_or_default();
        // 在线连接只能计入已登记且启用的 Endpoint，避免未登记或停用节点污染运行态统计。
        let endpoint_online = endpoint_online.min(endpoint_total.saturating_sub(endpoint_disabled));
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
        {
            let routes = self.routes.lock().await;
            for by_path in routes.values() {
                metrics.observed_routes += by_path.len();
                for route in by_path.values() {
                    metrics.active_sessions = metrics
                        .active_sessions
                        .saturating_add(route.traffic.active.load(Ordering::Relaxed));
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

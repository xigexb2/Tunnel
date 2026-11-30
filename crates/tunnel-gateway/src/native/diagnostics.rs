//! 观测原生监听和数据面许可，不向指标暴露地址或租户标识

use super::NativeIngress;
use tunnel_protocol::Kind;

pub(super) const TCP_SLOTS: usize = 1024;
pub(super) const UDP_SLOTS: usize = 256;

pub struct NativeMetrics {
    pub tcp_listeners: usize,
    pub udp_listeners: usize,
    pub tcp_slots_available: usize,
    pub udp_slots_available: usize,
    pub tcp_slots_limit: usize,
    pub udp_slots_limit: usize,
}

impl NativeIngress {
    /// 仅取原生监听传输的即时可用名额，供分段诊断显示。
    pub fn capacity_available(&self, kind: Kind) -> bool {
        let slots = match kind {
            Kind::Tcp => &self.tcp_slots,
            Kind::Udp => &self.udp_slots,
        };
        slots.available_permits() > 0
    }

    pub async fn metrics(&self) -> NativeMetrics {
        let mut metrics = NativeMetrics {
            tcp_listeners: 0,
            udp_listeners: 0,
            tcp_slots_available: self.tcp_slots.available_permits(),
            udp_slots_available: self.udp_slots.available_permits(),
            tcp_slots_limit: TCP_SLOTS,
            udp_slots_limit: UDP_SLOTS,
        };
        for listener in self.listeners.lock().await.values() {
            if !listener.task.is_finished() {
                match listener.key.kind {
                    Kind::Tcp => metrics.tcp_listeners += 1,
                    Kind::Udp => metrics.udp_listeners += 1,
                }
            }
        }
        metrics
    }
}

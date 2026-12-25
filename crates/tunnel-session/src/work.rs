//! 控制会话代次及单次工作票据。

use crate::{DeviceUse, SnapshotExchange, VisitorPortExchange};
use tokio::sync::{mpsc, oneshot};
use tunnel_protocol::Response;
use tunnel_storage::Client;
use tunnel_transport::Socket;
use uuid::Uuid;

mod resources;
pub use resources::{ResourceSample, ResourceWindow};

/// 由一个已认证设备控制任务持有的命令通道和协商能力
pub struct Control {
    pub peer_generation: u8,
    pub profile: Option<std::sync::Arc<tunnel_protocol::device_profile::DeviceProfile>>,
    /// 每次控制连接新建的运行代次，用于隔离旧票据和迟到确认
    pub generation: Uuid,
    /// 本代认证控制连接的建立时间，用于连续在线确认。
    pub connected_at: i64,
    /// 协商的主动心跳间隔，单位为秒，无值时未协商此能力
    pub heartbeat_secs: Option<u16>,
    pub heartbeat: Option<std::sync::Arc<crate::ControlHeartbeat>>,
    /// 资源样本归当前控制连接所有，断开或接管后随旧连接一起释放。
    pub resources: ResourceWindow,
    pub managed: bool,
    pub visits: Option<crate::VisitorLease>,
    pub visitor_ports: Option<mpsc::Sender<VisitorPortExchange>>,
    pub commands: mpsc::Sender<Response>,
    pub work_latency: std::sync::Arc<crate::metrics::ProviderLatency>,
    pub certificate: String,
    /// 持久签发代次，可跨同一张证书的多次控制连接保持一致
    pub identity_generation: i64,
    pub udp_session: bool,
    pub proxy_protocol: bool,
    pub proxy_protocol_v1: bool,
    pub proxy_udp: bool,
    pub target_headers: bool,
    pub p2p: bool,
    pub snapshots: Option<mpsc::Sender<SnapshotExchange>>,
    pub mapping_assignments: Option<std::collections::HashMap<String, i64>>,
    pub mapping_updates: Option<std::sync::Arc<tokio::sync::Notify>>,
    pub work_revision: bool,
    pub relay_protocols: Option<tunnel_protocol::relay_protocol::RelayProtocols>,
    pub relay_compression: Option<bool>,
}

/// 尚未领取的一次性工作票据，绑定提供端和当前控制代次
pub struct Pending {
    pub device: String,
    pub path: String,
    pub control_generation: Uuid,
    pub relay_protocol: Option<tunnel_protocol::relay_protocol::RelayProtocol>,
    pub relay_compression: Option<bool>,
    pub revision: Option<tunnel_protocol::snapshot::WorkRevision>,
    pub ready: oneshot::Sender<Bound>,
}

/// 已绑定并移交转发任务的提供端数据流及认证有效期
pub struct Bound {
    pub socket: Socket,
    /// 提供端实际使用的工作中继协议
    pub protocol: crate::RelayProtocol,
    /// 认证有效期的 Unix 秒值，使用方应同时监听设备吊销信号
    pub expires: i64,
    pub device_use: DeviceUse,
    pub identity_generation: i64,
}

/// 仅允许票据登记的设备通过原控制代次领取数据流
pub fn matches_provider(ticket: &Pending, device: &Client, generation: Option<Uuid>) -> bool {
    ticket.device == device.id && generation == Some(ticket.control_generation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_requires_matching_provider_and_control_generation() {
        let generation = Uuid::new_v4();
        let (ready, _) = oneshot::channel();
        let pending = Pending {
            device: "a".into(),
            path: "/mapping".into(),
            control_generation: generation,
            relay_protocol: None,
            relay_compression: None,
            revision: None,
            ready,
        };
        let mut device = Client {
            id: "b".into(),
            client_type: tunnel_storage::ClientType::Native,
            label: "设备".into(),
            note: String::new(),
            apply_global_security_group: true,
            rotate: 0,
            mqtt_access: None,
        };
        assert!(!matches_provider(&pending, &device, Some(generation)));
        device.id = "a".into();
        assert!(!matches_provider(&pending, &device, Some(Uuid::new_v4())));
        assert!(matches_provider(&pending, &device, Some(generation)));
    }
}

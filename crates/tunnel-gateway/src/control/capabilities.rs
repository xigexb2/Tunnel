//! 设备控制握手确认的能力集合。

use std::sync::Arc;
use tunnel_protocol::relay_protocol::RelayProtocols;
use uuid::Uuid;

#[derive(Default)]
pub(crate) struct ControlCapabilities {
    pub(crate) mqtt: bool,
    pub(crate) mqtt_activity: Option<tunnel_session::mqtt_runtime::MqttPeerActivity>,
    pub(crate) profile: Option<Arc<tunnel_protocol::device_profile::DeviceProfile>>,
    pub(crate) peer_generation: u8,
    pub(crate) relay_protocols: Option<RelayProtocols>,
    pub(crate) relay_compression: Option<bool>,
    pub(crate) udp_session: bool,
    pub(crate) proxy_protocol: bool,
    pub(crate) proxy_udp: bool,
    pub(crate) p2p: bool,
    pub(crate) p2p_candidates: bool,
    pub(crate) p2p_managed: bool,
    pub(crate) p2p_provider_audit: bool,
    pub(crate) p2p_provider_replay: bool,
    pub(crate) p2p_reuse: bool,
    pub(crate) p2p_signed_lease: bool,
    pub(crate) p2p_link_bandwidth: bool,
    pub(crate) p2p_prewarm: bool,
    pub(crate) p2p_traffic: bool,
    pub(crate) p2p_traffic_replay: bool,
    pub(crate) p2p_path_selection: bool,
    pub(crate) p2p_attempt: Option<Uuid>,
    pub(crate) p2p_backoff: Option<tunnel_protocol::p2p::BackoffReason>,
    pub(crate) rotation: bool,
    pub(crate) config_snapshot: bool,
    pub(crate) mapping_assignment: bool,
    pub(crate) work_revision: bool,
    pub(crate) device_logs: bool,
    pub(crate) xtcp_retry: bool,
    pub(crate) visitor_listener: bool,
    pub(crate) target_headers: bool,
    pub(crate) heartbeat_secs: Option<u16>,
    /// 对端已声明能够接收 DDNS 扩展配置。
    pub(crate) ddns: bool,
    /// 对端已声明能够解码 PROXY Protocol v1 工作命令。
    pub(crate) proxy_protocol_v1: bool,
}

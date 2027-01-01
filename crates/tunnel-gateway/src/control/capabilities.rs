//! 设备控制握手确认的能力集合。

use std::sync::Arc;
use tunnel_protocol::relay_protocol::RelayProtocols;
use uuid::Uuid;

#[derive(Default)]
pub(crate) struct ControlCapabilities {
    /// 由已认证设备公开元数据声明的 Endpoint 入口角色。
    pub(crate) endpoint: bool,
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

impl ControlCapabilities {
    /// 只接受当前网关和客户端均可兑现的设备功能要求。
    pub(super) fn validate_profile(&self, state: &tunnel_session::State) -> anyhow::Result<()> {
        use std::sync::atomic::Ordering;
        use tunnel_protocol::device_profile::FeatureGate;
        let Some(profile) = &self.profile else {
            return Ok(());
        };
        for (gate, expected) in &profile.feature_gates {
            let enabled = match gate {
                FeatureGate::ConfigSnapshot => self.config_snapshot,
                FeatureGate::P2p => self.p2p && state.p2p_enabled.load(Ordering::Relaxed),
                FeatureGate::ProxyProtocol => self.proxy_protocol,
                FeatureGate::UdpSession => self.udp_session,
            };
            anyhow::ensure!(enabled == *expected, "网关无法协商设备功能 {gate:?}");
        }
        Ok(())
    }

    /// Endpoint 必须具备托管访问端监听能力，不能以普通客户端能力冒充入口节点。
    pub(super) fn validate_endpoint(&self) -> anyhow::Result<()> {
        if self.endpoint {
            anyhow::ensure!(self.visitor_listener, "Endpoint 未协商托管访问端监听能力");
            anyhow::ensure!(
                self.heartbeat_secs.is_some(),
                "Endpoint 控制连接必须启用主动心跳"
            );
        }
        Ok(())
    }
}

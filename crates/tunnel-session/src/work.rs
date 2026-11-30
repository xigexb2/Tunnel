//! 控制会话代次及单次工作票据。

use crate::{DeviceUse, SnapshotExchange};
use tokio::sync::{mpsc, oneshot};
use tunnel_protocol::Response;
use tunnel_storage::Device;
use tunnel_transport::Socket;
use uuid::Uuid;

pub struct Control {
    pub generation: Uuid,
    pub commands: mpsc::Sender<Response>,
    pub certificate: String,
    pub identity_generation: i64,
    pub udp_session: bool,
    pub proxy_protocol: bool,
    pub p2p: bool,
    pub snapshots: Option<mpsc::Sender<SnapshotExchange>>,
    pub relay_protocols: Option<tunnel_protocol::relay_protocol::RelayProtocols>,
    pub relay_compression: Option<bool>,
}

pub struct Pending {
    pub device: String,
    pub control_generation: Uuid,
    pub relay_protocol: Option<tunnel_protocol::relay_protocol::RelayProtocol>,
    pub relay_compression: Option<bool>,
    pub ready: oneshot::Sender<Bound>,
}

pub struct Bound {
    pub socket: Socket,
    pub expires: i64,
    pub device_use: DeviceUse,
}

pub fn matches_provider(ticket: &Pending, device: &Device, generation: Option<Uuid>) -> bool {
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
            control_generation: generation,
            relay_protocol: None,
            relay_compression: None,
            ready,
        };
        let mut device = Device {
            id: "b".into(),
            label: "设备".into(),
            role: "provider".into(),
            rotate: 0,
        };
        assert!(!matches_provider(&pending, &device, Some(generation)));
        device.id = "a".into();
        assert!(!matches_provider(&pending, &device, Some(Uuid::new_v4())));
        assert!(matches_provider(&pending, &device, Some(generation)));
    }
}

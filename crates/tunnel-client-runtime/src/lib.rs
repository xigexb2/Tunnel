#![forbid(unsafe_code)]
//! 设备只处理经过网关认证的工作命令和管理端下发的业务配置。

use tokio::sync::{mpsc, watch};

mod control;
pub(crate) use control::control;
mod audit;
mod ddns;
mod device_logs;
mod device_resources;
mod managed_visitors;
mod mqtt;
pub mod operations;
mod p2p;
pub mod plugins;
mod relay_pool;
mod service;
mod snapshot;
mod udp;
mod visitor;
mod work;
pub use device_logs::{DeviceLogArchive, DeviceLogCapture};
pub use mqtt::{MqttBrokerConfig, MqttBrokerSecurity, MqttOptions, MqttPeerTopics};
pub use relay_pool::{MAX_RELAY_POOL_SIZE, RelayOptions};
use service::expect_ready;
pub use service::{
    PreparedControl, RetryBackoff, prepare_control, prepare_control_with_mqtt, serve_monitored,
    serve_monitored_with_mqtt, service, validate_relay,
};
pub use tunnel_transport::{RelayClientTuning, RelayFeatures, RelayTransportTuning};
use visitor::{VisitRoute, VisitorListener};

pub struct DeviceExtensionsChannel {
    pub config: watch::Sender<Option<tunnel_protocol::device_extensions::Config>>,
    pub applied: mpsc::Receiver<(uuid::Uuid, String, bool)>,
    pub logs: DeviceLogCapture,
}

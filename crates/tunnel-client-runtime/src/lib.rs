#![forbid(unsafe_code)]
//! 设备只处理经过网关认证的工作命令和管理端下发的业务配置。

use std::{future::Future, time::Duration};
use tokio::sync::{mpsc, watch};
use tunnel_device_identity::ActiveIdentity;
use uuid::Uuid;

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
    PreparedControl, RetryBackoff, prepare_control, prepare_control_with_mqtt,
    prepare_control_with_profile, serve_monitored, serve_monitored_with_mqtt,
    serve_monitored_with_profile, service, validate_relay,
};
pub use tunnel_transport::{RelayClientTuning, RelayFeatures, RelayTransportTuning};
use visitor::{VisitRoute, VisitorListener};

/// Endpoint 入口优先尝试经过服务端签发租约的 P2P 直连，协商失败时复用
/// 已接受的业务流回到 Server 中继。只有 QUIC 握手和租约提交成功才会
/// 进入直连桥接，避免把失败尝试伪装成 EndpointDirect 活跃会话。
#[allow(clippy::too_many_arguments)]
pub async fn endpoint_direct_or_relay<I, F, Fut>(
    gateway_endpoint: &str,
    identity: &ActiveIdentity,
    path: &str,
    grant: Uuid,
    peer: std::net::SocketAddr,
    io: I,
    budget: Duration,
    fallback: F,
) -> anyhow::Result<()>
where
    I: tunnel_transport::Io + 'static,
    F: FnOnce(I) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    // 访问者连接器会按服务端地址协商原生 TLS、WSS 或 QUIC，不能仅按
    // URL 字符串前缀关闭直连，否则常规 HTTPS 控制入口永远只能中继。
    if identity.tls.uses_upstream_proxy() || budget.is_zero() {
        return fallback(io).await;
    }
    match p2p::endpoint_visit(
        gateway_endpoint,
        (identity, &identity.trust),
        path,
        grant,
        peer,
        budget,
    )
    .await
    {
        Ok(direct) => direct.bridge_ingress(io).await,
        Err(error) => {
            tracing::info!(%error, path, %peer, gateway = gateway_endpoint, operation = "endpoint.direct", status = "relay_fallback", "Endpoint 直连协商失败，回退服务端中继");
            fallback(io).await
        }
    }
}

/// Endpoint 独立程序使用的托管入口控制器，复用客户端相同的租约和监听实现。
pub struct EndpointVisitors {
    inner: managed_visitors::ManagedVisitors,
}

impl EndpointVisitors {
    /// 使用设备身份观察通道创建入口控制器。
    pub fn new(
        config: &tunnel_device_identity::Config,
        identity: watch::Receiver<std::sync::Arc<tunnel_device_identity::ActiveIdentity>>,
    ) -> Self {
        Self {
            inner: managed_visitors::ManagedVisitors::new(config, identity),
        }
    }

    /// 应用服务端下发的入口配置，并返回协议确认消息。
    pub async fn apply(
        &mut self,
        config: tunnel_protocol::managed_visitors::Config,
    ) -> tunnel_protocol::Request {
        self.inner.apply(config).await
    }

    /// 预留一条监听地址，供服务端提前确认端口状态。
    pub fn reserve(
        &mut self,
        reservation: tunnel_protocol::managed_visitors::ListenerReservation,
    ) -> tunnel_protocol::managed_visitors::ListenerStatus {
        self.inner.reserve(reservation)
    }

    /// 清理已过期的监听预留。
    pub fn expire_reservations(&mut self) {
        self.inner.expire_reservations();
    }

    /// 返回最近一条监听预留的过期时间。
    pub fn next_reservation_expiration(&self) -> Option<tokio::time::Instant> {
        self.inner.next_reservation_expiration()
    }
}
pub struct DeviceExtensionsChannel {
    pub config: watch::Sender<Option<tunnel_protocol::device_extensions::Config>>,
    pub applied: mpsc::Receiver<(uuid::Uuid, String, bool)>,
    pub logs: DeviceLogCapture,
    /// Endpoint 入口配置通道。普通客户端保持为空，避免改变既有行为。
    pub ingress: Option<EndpointIngressChannel>,
}

/// Endpoint 入口管理器与控制连接之间的双向通道。
pub struct EndpointIngressChannel {
    pub config: mpsc::Sender<tunnel_protocol::endpoint_ingress::Config>,
    pub applied: mpsc::Receiver<tunnel_protocol::endpoint_ingress::Applied>,
    pub status: mpsc::Receiver<tunnel_protocol::endpoint_port_status::Report>,
}

//! 通过单个 Broker 会话建立设备控制和工作子流。

use anyhow::{Context, Result, ensure};
use rustls::pki_types::ServerName;
use serde::Deserialize;
use std::{path::Path, sync::Arc, time::Duration};
use tokio::time::timeout;
use tunnel_device_identity::{ActiveIdentity, Config};
pub use tunnel_mqtt::{BrokerConfig as MqttBrokerConfig, PeerTopics as MqttPeerTopics};
use tunnel_protocol::{
    control_auth::EXTENSIONS_TLS_ALPN,
    relay_protocol::{RelayProtocol, RelayProtocols},
};
use tunnel_transport::{self as wire, BridgeClient, BridgeHandle, BridgeStreamKind, Socket};
use uuid::Uuid;

const STREAM_AUTH_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MqttOptions {
    pub broker: MqttBrokerConfig,
    pub topics: MqttPeerTopics,
    pub server_name: String,
}

impl MqttOptions {
    pub fn resolve_paths(&mut self, directory: &Path) {
        self.broker.resolve_paths(directory);
    }

    pub fn validate(&self) -> Result<()> {
        self.broker.validate()?;
        self.topics.validate()?;
        self.server_name()?;
        Ok(())
    }

    fn server_name(&self) -> Result<ServerName<'static>> {
        ServerName::try_from(self.server_name.clone()).context("MQTT 隧道服务端证书名称无效")
    }

    pub(super) async fn connect(
        &self,
        id: &ActiveIdentity,
        heartbeat_secs: u16,
    ) -> Result<(Socket, BridgeClient)> {
        let mut tls = id.tls.tls_config();
        Arc::make_mut(&mut tls).alpn_protocols = vec![EXTENSIONS_TLS_ALPN.to_vec()];
        let bridge =
            tunnel_mqtt::connect(&self.broker, &self.topics, tls, self.server_name()?).await?;
        let bridge = BridgeClient::new(Box::new(bridge.stream));
        let stream = bridge.handle().open(BridgeStreamKind::Control).await?;
        let socket = wire::negotiate_bridge_control(
            stream,
            Some(heartbeat_secs),
            Some(RelayProtocols::new(RelayProtocol::Mqtt)),
        )
        .await?;
        Ok((socket, bridge))
    }
}

pub(super) async fn work(
    bridge: &BridgeHandle,
    protocol: Option<RelayProtocol>,
    compression: Option<bool>,
) -> Result<Socket> {
    ensure!(
        protocol.is_none_or(|mode| mode == RelayProtocol::Mqtt),
        "MQTT 工作流协议无效"
    );
    // 独立认证超时释放传输层子流，系统可继续处理同桥接会话内的其他任务。
    timeout(STREAM_AUTH_TIMEOUT, async {
        let mut stream = bridge.open(BridgeStreamKind::Work).await?;
        use tokio::io::AsyncWriteExt as _;
        let compression = compression.unwrap_or(false);
        stream.write_u8(u8::from(compression)).await?;
        stream.flush().await?;
        Ok(Socket::native(stream)
            .with_protocol(tunnel_protocol::binary::envelope::Protocol::Relay)
            .with_relay_compression(compression))
    })
    .await
    .context("MQTT 工作流认证超时")?
}

pub(super) async fn rotate(
    bridge: &BridgeHandle,
    config: &Config,
    id: &ActiveIdentity,
    operation_id: Option<Uuid>,
) -> Result<ActiveIdentity> {
    timeout(STREAM_AUTH_TIMEOUT, async {
        let stream = bridge.open(BridgeStreamKind::Renew).await?;
        let socket = wire::negotiate_bridge_control(stream, None, None).await?;
        config.rotate_over(id, operation_id, socket).await
    })
    .await
    .context("MQTT 设备轮换超时")?
}

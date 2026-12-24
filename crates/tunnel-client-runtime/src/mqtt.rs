//! 通过单个 Broker 会话建立设备控制和工作子流。

use anyhow::{Context, Result, ensure};
use rustls::pki_types::ServerName;
use serde::Deserialize;
use std::{path::Path, sync::Arc, time::Duration};
use tokio::time::timeout;
use tunnel_device_identity::{ActiveIdentity, Config};
pub use tunnel_mqtt::{
    BrokerConfig as MqttBrokerConfig, BrokerSecurity as MqttBrokerSecurity,
    PeerTopics as MqttPeerTopics,
};
use tunnel_protocol::{
    control_auth::{
        DDNS_PROXY_V1_TLS_ALPN, DDNS_TLS_ALPN, EXTENSIONS_TLS_ALPN, PROXY_V1_TLS_ALPN,
        RESOURCES_TLS_ALPN,
    },
    relay_protocol::{RelayProtocol, RelayProtocols},
};
use tunnel_transport::{self as wire, BridgeClient, BridgeHandle, BridgeStreamKind, Socket};
use uuid::Uuid;

const STREAM_AUTH_TIMEOUT: Duration = Duration::from_secs(5);

/// MQTT 接入的 Broker、独占主题和隧道服务端证书名称
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MqttOptions {
    pub broker: MqttBrokerConfig,
    pub topics: MqttPeerTopics,
    pub server_name: String,
}

impl MqttOptions {
    /// 将 Broker 配置中的相对文件路径基于主配置目录解析
    pub fn resolve_paths(&mut self, directory: &Path) {
        self.broker.resolve_paths(directory);
    }

    /// 在连接前验证 Broker、主题和证书名称
    pub fn validate(&self) -> Result<()> {
        self.broker.validate()?;
        self.topics.validate()?;
        self.server_name()?;
        Ok(())
    }

    fn server_name(&self) -> Result<ServerName<'static>> {
        ServerName::try_from(self.server_name.clone()).context("MQTT 隧道服务端证书名称无效")
    }

    /// 建立双向认证的 MQTT 承载，首条子流用于设备控制
    ///
    /// 返回的承载驱动需要与控制会话共同持有。释放驱动会取消该承载上的子流
    pub(super) async fn connect(
        &self,
        id: &ActiveIdentity,
        heartbeat_secs: u16,
    ) -> Result<(Socket, BridgeClient)> {
        // 即使 Broker 使用明文，内层握手仍须用设备身份和隧道根证书进行双向 PQC 认证。
        let mut tls = id.tls.tls_config();
        Arc::make_mut(&mut tls).alpn_protocols = vec![
            DDNS_PROXY_V1_TLS_ALPN.to_vec(),
            DDNS_TLS_ALPN.to_vec(),
            PROXY_V1_TLS_ALPN.to_vec(),
            RESOURCES_TLS_ALPN.to_vec(),
            EXTENSIONS_TLS_ALPN.to_vec(),
        ];
        let bridge =
            tunnel_mqtt::connect(&self.broker, &self.topics, tls, self.server_name()?).await?;
        let resources = matches!(
            bridge.alpn_protocol.as_deref(),
            Some(DDNS_PROXY_V1_TLS_ALPN | DDNS_TLS_ALPN | PROXY_V1_TLS_ALPN | RESOURCES_TLS_ALPN,)
        );
        let bridge = BridgeClient::new(Box::new(bridge.stream));
        let stream = bridge.handle().open(BridgeStreamKind::Control).await?;
        let socket = wire::negotiate_bridge_control(
            stream,
            Some(heartbeat_secs),
            Some(RelayProtocols::new(RelayProtocol::Mqtt)),
        )
        .await?;
        Ok((socket.with_device_resources(resources), bridge))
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

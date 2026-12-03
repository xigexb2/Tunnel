//! 控制连接的建立、切换与重连状态。

use crate::{
    DeviceExtensionsChannel, MqttOptions, RelayOptions, control, operations::ConnectionPhase,
};
use anyhow::{Context, Result, bail, ensure};
use ring::rand::{SecureRandom, SystemRandom};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::{Request, Response, device_logs::Event};
use tunnel_transport::{self as wire, Socket};

use super::relay_pool::RelayConnectors;

const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const CONTROL_RETRY_INITIAL: Duration = Duration::from_secs(1);
const CONTROL_RETRY_MAX: Duration = Duration::from_secs(30);
const CONTROL_STABLE_AFTER: Duration = Duration::from_secs(15);
const TOKEN_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// 候选设置下已经通过网关认证并收到就绪确认的控制连接。
pub struct PreparedControl {
    pub(super) socket: Socket,
    pub(super) relay: Option<RelayConnectors>,
    pub(super) bridge: Option<wire::BridgeClient>,
}

/// 复用运行时连接工厂执行配置校验，不访问网络。
pub fn validate_relay(identity: &ActiveIdentity, relay: Option<&RelayOptions>) -> Result<()> {
    relay
        .map(|options| options.connect(&identity.tls))
        .transpose()?;
    Ok(())
}

/// 使用候选配置建立控制连接。收到网关就绪确认后可直接转入托管运行。
pub async fn prepare_control(
    config: &Config,
    id: &ActiveIdentity,
    relay: Option<&RelayOptions>,
) -> Result<PreparedControl> {
    prepare_control_with_mqtt(config, id, relay, None).await
}

pub async fn prepare_control_with_mqtt(
    config: &Config,
    id: &ActiveIdentity,
    relay: Option<&RelayOptions>,
    mqtt: Option<&MqttOptions>,
) -> Result<PreparedControl> {
    if let Some(mqtt) = mqtt {
        ensure!(relay.is_none(), "MQTT 接入不能同时配置直连工作中继");
        let (socket, bridge) = timeout(CONTROL_CONNECT_TIMEOUT, async {
            let (mut socket, bridge) = mqtt.connect(id, config.control_heartbeat_secs).await?;
            wire::send(&mut socket, &Request::ControlManaged).await?;
            expect_ready(&mut socket).await?;
            Ok::<_, anyhow::Error>((socket, bridge))
        })
        .await
        .context("MQTT 控制连接未在期限内完成认证")??;
        return Ok(PreparedControl {
            socket,
            relay: None,
            bridge: Some(bridge),
        });
    }
    let relay = relay.map(|options| options.connect(&id.tls)).transpose()?;
    let socket = timeout(CONTROL_CONNECT_TIMEOUT, async {
        let mut socket = wire::connect_control(
            &config.endpoint,
            &id.tls,
            !id.tls.uses_upstream_proxy(),
            true,
            relay.as_ref().map(|connectors| connectors.protocols),
            relay
                .as_ref()
                .map(|connectors| connectors.default_compression),
            config.control_heartbeat_secs,
        )
        .await?;
        wire::send(&mut socket, &Request::ControlManaged).await?;
        expect_ready(&mut socket).await?;
        Ok::<_, anyhow::Error>(socket)
    })
    .await
    .context("控制连接未在期限内完成认证")??;
    Ok(PreparedControl {
        socket,
        relay,
        bridge: None,
    })
}

pub(super) async fn expect_ready(socket: &mut Socket) -> Result<()> {
    match wire::receive(socket).await? {
        Response::Ready => Ok(()),
        Response::Error { message } => bail!("{message}"),
        _ => bail!("服务端未确认就绪"),
    }
}

/// 运行托管控制会话并维持原有调用契约。
pub async fn service(
    config: Config,
    identity: watch::Sender<Arc<ActiveIdentity>>,
    relay: Option<RelayOptions>,
    extensions: DeviceExtensionsChannel,
) -> Result<()> {
    let (phase, _) = watch::channel(ConnectionPhase::Connecting);
    serve_monitored(config, identity, relay, extensions, phase, None).await
}

/// 运行托管控制会话并提供当前控制连接阶段。
pub async fn serve_monitored(
    config: Config,
    identity: watch::Sender<Arc<ActiveIdentity>>,
    relay: Option<RelayOptions>,
    extensions: DeviceExtensionsChannel,
    phase: watch::Sender<ConnectionPhase>,
    prepared: Option<PreparedControl>,
) -> Result<()> {
    serve_monitored_with_mqtt(config, identity, relay, None, extensions, phase, prepared).await
}

/// 启动受监控的 MQTT 或直连接入。
pub async fn serve_monitored_with_mqtt(
    config: Config,
    identity: watch::Sender<Arc<ActiveIdentity>>,
    relay: Option<RelayOptions>,
    mqtt: Option<MqttOptions>,
    mut extensions: DeviceExtensionsChannel,
    phase: watch::Sender<ConnectionPhase>,
    mut prepared: Option<PreparedControl>,
) -> Result<()> {
    let mut jobs = JoinSet::new();
    let _reports = mqtt
        .is_none()
        .then(|| crate::p2p::report_queue::start(config.clone(), identity.subscribe()));
    let slots = Arc::new(Semaphore::new(256));
    let random = SystemRandom::new();
    let mut retry = CONTROL_RETRY_INITIAL;
    let mut refresh_after = Instant::now();
    loop {
        let old = identity.borrow().clone();
        let connection = match prepared.take() {
            Some(connection) => Ok(connection),
            None => prepare_control_with_mqtt(&config, &old, relay.as_ref(), mqtt.as_ref()).await,
        };
        let connection_failed = connection.is_err();
        let outcome = match connection {
            Ok(connection) => {
                phase.send_replace(ConnectionPhase::Online);
                let online_since = Instant::now();
                let result = control(
                    &config,
                    &old,
                    &slots,
                    &mut jobs,
                    connection,
                    &mut extensions,
                    identity.subscribe(),
                )
                .await;
                if online_since.elapsed() >= CONTROL_STABLE_AFTER {
                    retry = CONTROL_RETRY_INITIAL;
                }
                result
            }
            Err(error) => Err(error),
        };
        phase.send_replace(ConnectionPhase::Reconnecting);
        extensions.config.send_replace(None);
        match outcome {
            Ok(new) => {
                extensions.logs.record(Event::IdentityRotated);
                identity.send_replace(Arc::new(new));
                retry = CONTROL_RETRY_INITIAL;
                continue;
            }
            Err(error) => {
                extensions.logs.record(Event::ControlDisconnected);
                let mut sample = [0; 2];
                let _ = random.fill(&mut sample);
                let range = (retry / 4).as_millis() as u64 + 1;
                let jitter = Duration::from_millis(u64::from(u16::from_le_bytes(sample)) % range);
                let delay = retry - jitter;
                tracing::warn!(
                    error = %format_args!("{error:#}"),
                    retry_delay_ms = delay.as_millis() as u64,
                    "控制连接异常，将按退避间隔重连"
                );
                ensure!(
                    identity.borrow().identity.expires_at > tunnel_pki::now(),
                    "设备身份已过期"
                );
                if mqtt.is_none() && connection_failed && Instant::now() >= refresh_after {
                    refresh_after = Instant::now() + TOKEN_REFRESH_INTERVAL;
                    match config.refresh_transport_token(&old).await {
                        Ok(Some(updated)) => {
                            identity.send_replace(Arc::new(updated));
                            retry = CONTROL_RETRY_INITIAL;
                            tracing::info!("已更新设备传输口令");
                            continue;
                        }
                        Ok(None) => {}
                        Err(error) => tracing::debug!(%error, "未能更新设备传输口令"),
                    }
                }
                sleep(delay).await;
                retry = (retry * 2).min(CONTROL_RETRY_MAX);
            }
        }
    }
}

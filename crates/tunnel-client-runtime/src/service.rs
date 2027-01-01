//! 控制连接的建立、切换与重连状态。

use crate::{
    DeviceExtensionsChannel, MqttOptions, RelayOptions, audit, control, operations::ConnectionPhase,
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
use tunnel_protocol::{Request, Response, device_logs::Event, device_profile::DeviceProfile};
use tunnel_transport::{self as wire, Socket};

use super::relay_pool::RelayConnectors;

pub(crate) mod console;
mod identity_recovery;

const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const CONTROL_STABLE_AFTER: Duration = Duration::from_secs(15);
const TOKEN_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// 首次签发与控制重连共用的有界指数退避。
pub struct RetryBackoff {
    base: Duration,
    random: SystemRandom,
}

impl Default for RetryBackoff {
    /// 以一秒为首次重试的基准间隔。
    fn default() -> Self {
        Self {
            base: Duration::from_secs(1),
            random: SystemRandom::new(),
        }
    }
}

impl RetryBackoff {
    /// 返回本次等待时长，按百分之二十五以内的随机量缩短间隔，基准最多三十秒。
    pub fn next_delay(&mut self) -> Duration {
        let mut sample = [0; 2];
        let _ = self.random.fill(&mut sample);
        let range = (self.base / 4).as_millis() as u64 + 1;
        let jitter = Duration::from_millis(u64::from(u16::from_le_bytes(sample)) % range);
        let delay = self.base - jitter;
        self.base = (self.base * 2).min(Duration::from_secs(30));
        delay
    }
}

/// 候选设置下已经通过网关认证并收到就绪确认的控制连接。
pub struct PreparedControl {
    pub(super) socket: Socket,
    pub(super) relay: Option<RelayConnectors>,
    pub(super) bridge: Option<wire::BridgeClient>,
}

pub(super) async fn rotate_identity(
    config: &Config,
    identity: &ActiveIdentity,
    bridge: Option<&wire::BridgeHandle>,
    operation_id: Option<uuid::Uuid>,
) -> Result<ActiveIdentity> {
    match bridge {
        Some(bridge) => crate::mqtt::rotate(bridge, config, identity, operation_id).await,
        None => config.rotate(identity, operation_id).await,
    }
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
    prepare_control_with_profile(config, id, relay, None, None).await
}

/// 建立直连或 MQTT 控制会话，收到网关就绪确认后交付给运行任务
///
/// MQTT 与直连工作中继互斥。自动回落重选协议时，先关闭旧控制连接再重新认证
pub async fn prepare_control_with_mqtt(
    config: &Config,
    id: &ActiveIdentity,
    relay: Option<&RelayOptions>,
    mqtt: Option<&MqttOptions>,
) -> Result<PreparedControl> {
    prepare_control_with_profile(config, id, relay, mqtt, None).await
}

/// 建立控制会话并使用调用方提供的设备公开资料。
/// Endpoint 通过该入口声明受限角色，业务转发仍复用托管访问运行时。
pub async fn prepare_control_with_profile(
    config: &Config,
    id: &ActiveIdentity,
    relay: Option<&RelayOptions>,
    mqtt: Option<&MqttOptions>,
    profile: Option<DeviceProfile>,
) -> Result<PreparedControl> {
    ensure!(id.identity.expires_at > tunnel_pki::now(), "设备证书已过期");
    let actor = if profile.as_ref().is_some_and(DeviceProfile::is_endpoint) {
        "endpoint"
    } else {
        "client"
    };
    audit::started(
        actor,
        &config.endpoint,
        "control.authenticate",
        if mqtt.is_some() {
            "transport=mqtt"
        } else {
            "transport=direct"
        },
    );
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
    let (mut connectors, retry_after_authentication) = match relay {
        Some(options) => {
            let (connectors, retry) = options.connect_for_control(&id.tls).await?;
            (Some(connectors), retry)
        }
        None => (None, false),
    };
    let mut socket = connect_managed(config, id, connectors.as_ref(), profile.as_ref()).await?;
    if let Some(options) = relay.filter(|_| retry_after_authentication) {
        // 新签发或轮换的证书可能需要先由控制连接确认，才能用于中继认证。
        let (selected, _) = options.connect_for_control(&id.tls).await?;
        if connectors
            .as_ref()
            .is_some_and(|current| current.protocols != selected.protocols)
        {
            // 先关闭旧会话，避免按旧声明收到与新中继不匹配的票据。
            drop(socket);
            socket = connect_managed(config, id, Some(&selected), profile.as_ref()).await?;
            connectors = Some(selected);
        }
    }
    Ok(PreparedControl {
        socket,
        relay: connectors,
        bridge: None,
    })
}

async fn connect_managed(
    config: &Config,
    id: &ActiveIdentity,
    relay: Option<&RelayConnectors>,
    profile: Option<&DeviceProfile>,
) -> Result<Socket> {
    timeout(CONTROL_CONNECT_TIMEOUT, async {
        let mut socket = match profile {
            Some(profile) => {
                wire::connect_control_with_profile(
                    &config.endpoint,
                    &id.tls,
                    !id.tls.uses_upstream_proxy(),
                    true,
                    relay.map(|connectors| connectors.protocols),
                    relay.map(|connectors| connectors.default_compression),
                    config.control_heartbeat_secs,
                    profile.clone(),
                )
                .await?
            }
            None => {
                wire::connect_control(
                    &config.endpoint,
                    &id.tls,
                    !id.tls.uses_upstream_proxy(),
                    true,
                    relay.map(|connectors| connectors.protocols),
                    relay.map(|connectors| connectors.default_compression),
                    config.control_heartbeat_secs,
                )
                .await?
            }
        };
        wire::send(&mut socket, &Request::ControlManaged).await?;
        expect_ready(&mut socket).await?;
        Ok::<_, anyhow::Error>(socket)
    })
    .await
    .context("控制连接未在期限内完成认证")?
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
    serve_monitored_with_profile(
        config, identity, relay, None, extensions, phase, prepared, None,
    )
    .await
}

/// 运行 MQTT 或直连控制会话并发布连接阶段
///
/// 身份仍有效时按有界退避持续重连，持久换证成功后发布新身份并重建控制连接
pub async fn serve_monitored_with_mqtt(
    config: Config,
    identity: watch::Sender<Arc<ActiveIdentity>>,
    relay: Option<RelayOptions>,
    mqtt: Option<MqttOptions>,
    extensions: DeviceExtensionsChannel,
    phase: watch::Sender<ConnectionPhase>,
    prepared: Option<PreparedControl>,
) -> Result<()> {
    serve_monitored_with_profile(
        config, identity, relay, mqtt, extensions, phase, prepared, None,
    )
    .await
}

/// 运行托管控制会话，并在所有重连和轮换连接中沿用设备公开资料。
#[allow(clippy::too_many_arguments)]
pub async fn serve_monitored_with_profile(
    config: Config,
    identity: watch::Sender<Arc<ActiveIdentity>>,
    relay: Option<RelayOptions>,
    mqtt: Option<MqttOptions>,
    mut extensions: DeviceExtensionsChannel,
    phase: watch::Sender<ConnectionPhase>,
    mut prepared: Option<PreparedControl>,
    profile: Option<DeviceProfile>,
) -> Result<()> {
    let actor = if profile.as_ref().is_some_and(DeviceProfile::is_endpoint) {
        "endpoint"
    } else {
        "client"
    };
    crate::p2p::validate_environment_aliases()?;
    if mqtt.is_none() {
        crate::p2p::validate_environment()?;
    }
    let mut jobs = JoinSet::new();
    let mut reports = mqtt
        .is_none()
        .then(|| crate::p2p::report_queue::start(config.clone(), identity.subscribe()));
    let slots = Arc::new(Semaphore::new(256));
    let mut retry = RetryBackoff::default();
    let mut retry_attempt = 0_u64;
    let mut refresh_after = Instant::now();
    // 同一登记密钥在两处误启动时，每次运行仅允许被拒后主动接管一次，正常到期恢复独立。
    let mut allow_reenrollment = true;
    loop {
        let old = identity.borrow().clone();
        if old.identity.expires_at <= tunnel_pki::now() {
            prepared = None;
            jobs.shutdown().await;
            if let Some(mut workers) = reports.take() {
                workers.shutdown().await;
            }
            identity_recovery::recover(&config, &identity, mqtt.is_some(), &phase).await;
            reports = Some(crate::p2p::report_queue::start(
                config.clone(),
                identity.subscribe(),
            ));
            retry = RetryBackoff::default();
            continue;
        }
        let connection = match prepared.take() {
            Some(connection) => Ok(connection),
            None => {
                prepare_control_with_profile(
                    &config,
                    &old,
                    relay.as_ref(),
                    mqtt.as_ref(),
                    profile.clone(),
                )
                .await
            }
        };
        let connection_failed = connection.is_err();
        let outcome = match connection {
            Ok(connection) => {
                phase.send_replace(ConnectionPhase::Online);
                let online_since = Instant::now();
                let remaining = old.identity.expires_at.saturating_sub(tunnel_pki::now());
                let result = timeout(
                    Duration::from_secs(remaining.max(0) as u64),
                    control(
                        &config,
                        &old,
                        actor,
                        &slots,
                        &mut jobs,
                        connection,
                        &mut extensions,
                        identity.subscribe(),
                    ),
                )
                .await
                .unwrap_or_else(|error| Err(error).context("当前控制连接的设备证书已过期"));
                if online_since.elapsed() >= CONTROL_STABLE_AFTER {
                    retry = RetryBackoff::default();
                    retry_attempt = 0;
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
                retry = RetryBackoff::default();
                retry_attempt = 0;
                continue;
            }
            Err(error) => {
                extensions.logs.record(Event::ControlDisconnected);
                if old.identity.expires_at <= tunnel_pki::now() {
                    continue;
                }
                if mqtt.is_none() && connection_failed && Instant::now() >= refresh_after {
                    refresh_after = Instant::now() + TOKEN_REFRESH_INTERVAL;
                    match config.refresh_or_reenroll(&old, allow_reenrollment).await {
                        Ok(Some(updated)) => {
                            let replaced = updated.identity.chain != old.identity.chain;
                            if replaced {
                                allow_reenrollment = false;
                                jobs.shutdown().await;
                                if let Some(mut workers) = reports.take() {
                                    workers.shutdown().await;
                                }
                                extensions.logs.record(Event::IdentityRotated);
                                audit::success(
                                    actor,
                                    &config.endpoint,
                                    "identity.refresh",
                                    "identity=replaced",
                                );
                            } else {
                                audit::success(
                                    actor,
                                    &config.endpoint,
                                    "identity.refresh",
                                    "identity=reused",
                                );
                            }
                            identity.send_replace(Arc::new(updated));
                            if replaced {
                                reports = Some(crate::p2p::report_queue::start(
                                    config.clone(),
                                    identity.subscribe(),
                                ));
                            }
                            retry = RetryBackoff::default();
                            retry_attempt = 0;
                            continue;
                        }
                        Ok(None) => {}
                        Err(error) => audit::failure(
                            actor,
                            &config.endpoint,
                            "identity.refresh",
                            "failure",
                            &format!("error={error:#}"),
                        ),
                    }
                }
                retry_attempt = retry_attempt.saturating_add(1);
                let delay = retry.next_delay();
                let detail = format!(
                    "error_kind={} retry_attempt={} retry_delay_ms={} error={error:#}",
                    classify_control_failure(&error),
                    retry_attempt,
                    delay.as_millis(),
                );
                audit::failure(
                    actor,
                    &config.endpoint,
                    "control.connect",
                    "retrying",
                    &detail,
                );
                sleep(delay).await;
            }
        }
    }
}

fn classify_control_failure(error: &anyhow::Error) -> &'static str {
    let text = format!("{error:#}").to_ascii_lowercase();
    if text.contains("unknown field")
        || text.contains("invalid type")
        || text.contains("反序列化")
        || text.contains("控制响应无效")
    {
        "protocol_decode"
    } else if text.contains("超时")
        || text.contains("timeout")
        || text.contains("heartbeat")
        || text.contains("控制连接已结束")
    {
        "control_timeout"
    } else if text.contains("拨号")
        || text.contains("tls")
        || text.contains("入口")
        || text.contains("connection")
        || text.contains("network")
    {
        "transport_or_handshake"
    } else {
        "control_error"
    }
}

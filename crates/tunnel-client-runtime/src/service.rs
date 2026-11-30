//! 控制连接的建立、切换与重连状态。

use crate::{DeviceExtensionsChannel, RelayOptions, control, operations::ConnectionPhase};
use anyhow::{Result, bail, ensure};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
    time::sleep,
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::{Request, Response, device_logs::Event};
use tunnel_transport::{self as wire, Socket};

use super::relay_pool::RelayConnectors;

/// 候选设置下已经通过网关认证并收到就绪确认的控制连接。
pub struct PreparedControl {
    pub(super) socket: Socket,
    pub(super) relay: Option<RelayConnectors>,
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
    let relay = relay.map(|options| options.connect(&id.tls)).transpose()?;
    let mut socket = wire::connect_control(
        &config.endpoint,
        &id.tls,
        !id.tls.uses_upstream_proxy(),
        true,
        relay.as_ref().map(|connectors| connectors.protocols),
        relay
            .as_ref()
            .map(|connectors| connectors.default_compression),
    )
    .await?;
    wire::send(&mut socket, &Request::ControlManaged).await?;
    expect_ready(&mut socket).await?;
    Ok(PreparedControl { socket, relay })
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
    mut extensions: DeviceExtensionsChannel,
    phase: watch::Sender<ConnectionPhase>,
    mut prepared: Option<PreparedControl>,
) -> Result<()> {
    let mut jobs = JoinSet::new();
    let _reports = crate::p2p::report_queue::start(config.clone(), identity.subscribe());
    let slots = Arc::new(Semaphore::new(256));
    loop {
        let old = identity.borrow().clone();
        let connection = match prepared.take() {
            Some(connection) => Ok(connection),
            None => prepare_control(&config, &old, relay.as_ref()).await,
        };
        let outcome = match connection {
            Ok(connection) => {
                phase.send_replace(ConnectionPhase::Online);
                control(
                    &config,
                    &old,
                    &slots,
                    &mut jobs,
                    connection,
                    &mut extensions,
                    identity.subscribe(),
                )
                .await
            }
            Err(error) => Err(error),
        };
        phase.send_replace(ConnectionPhase::Reconnecting);
        extensions.config.send_replace(None);
        match outcome {
            Ok(new) => {
                extensions.logs.record(Event::IdentityRotated);
                identity.send_replace(Arc::new(new));
                continue;
            }
            Err(error) => {
                extensions.logs.record(Event::ControlDisconnected);
                tracing::warn!(error = %format_args!("{error:#}"), "控制连接已断开，将重连");
            }
        }
        ensure!(
            identity.borrow().identity.expires_at > tunnel_pki::now(),
            "设备身份已过期"
        );
        sleep(Duration::from_secs(2)).await;
    }
}

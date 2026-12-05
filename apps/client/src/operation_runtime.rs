//! 串行监督本机请求，候选连接接管前保留当前控制任务。

use crate::{Command, RelayConfig, device_runtime, forward, identity, resolve_cli, shutdown};
use anyhow::{Context, Result, ensure};
use clap::ArgMatches;
use forward::operations::{
    ClientStatus, ConnectionPhase, Operation, OperationError, OperationsHost, Request,
};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    sync::{mpsc, watch},
    time::{Interval, MissedTickBehavior, interval, sleep, timeout},
};
use tunnel_logging::LogArgs;

const RELOAD_TIMEOUT: Duration = Duration::from_secs(10);

/// 同一运行代次的连接配置与已验证设备身份
struct Settings {
    config: identity::Config,
    relay: Option<forward::RelayOptions>,
    mqtt: Option<forward::MqttOptions>,
    active: Arc<identity::ActiveIdentity>,
    log_path: PathBuf,
}

impl Settings {
    /// 按启动或重载权限加载身份。重载仅验证现有材料，启动可发起签发
    async fn load(
        config: identity::Config,
        relay: Option<forward::RelayOptions>,
        mqtt: Option<forward::MqttOptions>,
        log_path: PathBuf,
        allow_issue: bool,
    ) -> Result<Self> {
        let active = match (mqtt.is_some(), allow_issue) {
            (true, true) => config.ensure_mqtt_identity()?,
            (true, false) => config
                .verify_mqtt_identity()?
                .context("设备身份尚未初始化")?,
            (false, true) => ensure_identity(&config).await?,
            (false, false) => config.verify().await?.context("设备身份尚未签发")?,
        };
        let active = Arc::new(active);
        forward::validate_relay(&active, relay.as_ref())?;
        Ok(Self {
            config,
            relay,
            mqtt,
            active,
            log_path,
        })
    }

    fn same_configuration(&self, other: &Self) -> bool {
        self.config.endpoint == other.config.endpoint
            && self.config.source == other.config.source
            && self.config.web_ca == other.config.web_ca
            && self.config.client_key == other.config.client_key
            && self.config.web_endpoint == other.config.web_endpoint
            && self.config.dial == other.config.dial
            && self.config.control_heartbeat_secs == other.config.control_heartbeat_secs
            && self.relay == other.relay
            && self.mqtt == other.mqtt
    }
}

/// 复用同一份已落盘的候选申请，等待服务端恢复首次签发或取回传输口令。
async fn ensure_identity(config: &identity::Config) -> Result<identity::ActiveIdentity> {
    let mut backoff = forward::RetryBackoff::default();
    loop {
        match config.ensure_identity().await {
            Err(error) if identity::is_retryable_enrollment_error(&error) => {
                let delay = backoff.next_delay();
                tracing::warn!(
                    error = %format_args!("{error:#}"),
                    retry_delay_ms = delay.as_millis() as u64,
                    "设备身份初始化暂未完成，将按退避间隔重试"
                );
                sleep(delay).await;
            }
            result => return result,
        }
    }
}

/// 签发期间发布启动状态，并保持本机停止命令可用。
async fn startup_operations(
    host: &OperationsHost,
    polling: &mut Interval,
    relay_configured: bool,
) -> Request {
    loop {
        polling.tick().await;
        let Ok(Some(request)) = host.pending() else {
            continue;
        };
        let result = match request.operation() {
            Operation::Status => Ok(ClientStatus {
                phase: ConnectionPhase::Connecting,
                process_id: Some(std::process::id()),
                config_generation: Some(1),
                identity_expires_at: None,
                relay_configured: Some(relay_configured),
            }),
            Operation::Reload => Err(OperationError::ConfigurationRejected),
            Operation::Stop => return request,
        };
        if host.respond(request, result).is_err() {
            tracing::debug!("无法发布本机运维应答");
        }
    }
}

enum Switch {
    Stop(Request),
    Reload(Request, Box<(Settings, Option<forward::PreparedControl>)>),
}

/// 监督本机运维请求和连接代次。旧扩展退出后才接管新代次或确认停机
pub(super) async fn run(
    mut config: identity::Config,
    relay: RelayConfig,
    mqtt: Option<forward::MqttOptions>,
    log_path: PathBuf,
    matches: &ArgMatches,
    log: &LogArgs,
) -> Result<()> {
    let relay = relay.resolve(&config, mqtt.is_some())?;
    let relay_configured = relay.is_some() || mqtt.is_some();
    let mut builder = tokio::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder
        .create(&config.directory)
        .await
        .context("创建设备身份目录")?;
    config.directory = tokio::fs::canonicalize(&config.directory)
        .await
        .context("定位设备身份目录")?;
    // 签发前取得运行锁，等待过程中阻止第二个运行实例并响应本机运维。
    let host = OperationsHost::acquire(&config.directory)?;
    let shutdown = shutdown();
    tokio::pin!(shutdown);
    let mut polling = interval(Duration::from_millis(200));
    polling.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut settings = tokio::select! {
        result = &mut shutdown => return result,
        request = startup_operations(&host, &mut polling, relay_configured) => {
            return host.respond(request, Ok(ClientStatus::stopped()));
        }
        result = Settings::load(config, relay, mqtt, log_path, true) => result?,
    };
    let (logs, archive) = forward::DeviceLogCapture::open(settings.log_path.clone());
    let mut generation = 1;
    let mut prepared = None;
    let result = async {
        loop {
            let initial = if prepared.is_some() {
                ConnectionPhase::Online
            } else {
                ConnectionPhase::Connecting
            };
            let (phase, observed_phase) = watch::channel(initial);
            let (identity, observed_identity) = watch::channel(settings.active.clone());
            let (runtime, observed_runtime) = watch::channel(None);
            let (applied, acknowledgements) = mpsc::channel(16);
            let operation = LocalOperations {
                host: &host,
                matches,
                current: &settings,
                log,
                generation,
                phase: observed_phase,
                active: observed_identity.clone(),
            };
            let mut extension = tokio::spawn(device_runtime::serve(
                observed_runtime,
                applied,
                settings.config.clone(),
                observed_identity,
            ));
            let (outcome, extension_finished) = {
                // 独立保存控制任务状态，避免中继握手和本机重载的 Future 同时推高主线程栈峰值。
                let service = Box::pin(forward::serve_monitored_with_mqtt(
                    settings.config.clone(),
                    identity,
                    settings.relay.clone(),
                    settings.mqtt.clone(),
                    forward::DeviceExtensionsChannel {
                        config: runtime,
                        applied: acknowledgements,
                        logs: logs.clone(),
                    },
                    phase,
                    prepared.take(),
                ));
                tokio::select! {
                    switched = operation.next(&mut polling) => (Ok(Some(switched)), false),
                    result = service => (result.map(|()| None), false),
                    result = &mut shutdown => (result.map(|()| None), false),
                    result = &mut extension => (result.context("设备扩展任务退出失败")?.map(|()| None), true),
                }
            };
            if !extension_finished {
                // 连接任务退出后配置发布端被释放，扩展完成监听回收后才能切换代次。
                extension.await.context("设备扩展任务退出失败")??;
            }
            match outcome? {
                Some(Switch::Reload(request, next)) => {
                    let (candidate, connection) = *next;
                    settings = candidate;
                    generation += 1;
                    prepared = connection;
                    let phase = if prepared.is_some() {
                        ConnectionPhase::Online
                    } else {
                        ConnectionPhase::Connecting
                    };
                    let status = snapshot(
                        &settings.active,
                        settings.relay.is_some() || settings.mqtt.is_some(),
                        generation,
                        phase,
                    );
                    if host.respond(request, Ok(status)).is_err() {
                        tracing::warn!(generation, "启动配置已切换，本机运维应答未写入");
                    } else if prepared.is_some() {
                        tracing::info!(generation, "连接配置已重新载入，网关已确认控制连接");
                    } else {
                        tracing::info!(generation, "MQTT 配置已重新载入，正在重连 Broker");
                    }
                }
                Some(Switch::Stop(request)) => {
                    host.respond(request, Ok(ClientStatus::stopped()))?;
                    break;
                }
                None => break,
            }
        }
        Ok(())
    }
    .await;
    drop(logs);
    archive.finish().await;
    drop(host);
    result
}

struct LocalOperations<'a> {
    host: &'a OperationsHost,
    matches: &'a ArgMatches,
    current: &'a Settings,
    log: &'a LogArgs,
    generation: u64,
    phase: watch::Receiver<ConnectionPhase>,
    active: watch::Receiver<Arc<identity::ActiveIdentity>>,
}

impl LocalOperations<'_> {
    async fn next(self, polling: &mut Interval) -> Switch {
        loop {
            polling.tick().await;
            // 本机运维文件损坏不能使业务连接停止。
            let Ok(Some(request)) = self.host.pending() else {
                continue;
            };
            let result = match request.operation() {
                Operation::Status => Ok(()),
                Operation::Reload => match self.reload().await {
                    Ok(Some(next)) => return Switch::Reload(request, Box::new(next)),
                    Ok(None) => Ok(()),
                    Err(error) => Err(error),
                },
                Operation::Stop => return Switch::Stop(request),
            };
            let state = result.map(|()| {
                snapshot(
                    &self.active.borrow(),
                    self.current.relay.is_some() || self.current.mqtt.is_some(),
                    self.generation,
                    *self.phase.borrow(),
                )
            });
            if self.host.respond(request, state).is_err() {
                tracing::debug!("无法发布本机运维应答");
            }
        }
    }

    async fn reload(
        &self,
    ) -> std::result::Result<Option<(Settings, Option<forward::PreparedControl>)>, OperationError>
    {
        let (candidate, log) = timeout(RELOAD_TIMEOUT, self.load_candidate())
            .await
            .map_err(|_| OperationError::ConfigurationRejected)?
            .map_err(|_| OperationError::ConfigurationRejected)?;
        if &log != self.log || candidate.log_path != self.current.log_path {
            return Err(OperationError::LoggingRestartRequired);
        }
        let previous = self.active.borrow().clone();
        if candidate.active.identity.chain != previous.identity.chain {
            return Err(OperationError::IdentityChanged);
        }
        if candidate.mqtt.is_some() {
            // Broker 同一客户端标识只接受一个活跃连接。先释放旧连接，再使用候选配置重连。
            return Ok(Some((candidate, None)));
        }
        if self.current.same_configuration(&candidate)
            && *self.phase.borrow() == ConnectionPhase::Online
        {
            return Ok(None);
        }
        let connection = timeout(
            RELOAD_TIMEOUT,
            forward::prepare_control_with_mqtt(
                &candidate.config,
                &candidate.active,
                candidate.relay.as_ref(),
                candidate.mqtt.as_ref(),
            ),
        )
        .await
        .map_err(|_| OperationError::GatewayUnavailable)?
        .map_err(|_| OperationError::GatewayUnavailable)?;
        Ok(Some((candidate, Some(connection))))
    }

    async fn load_candidate(&self) -> Result<(Settings, LogArgs)> {
        let matches = self.matches.clone();
        let cli = tokio::task::spawn_blocking(move || resolve_cli(&matches)).await??;
        let data_path = cli.data_directory()?;
        let default_log_path = tunnel_config::default_log_path(&data_path);
        let log_path = cli.log.path(&default_log_path).to_owned();
        let mut config = cli.device_config(data_path).await?;
        let Command::Run(relay) = cli.command else {
            anyhow::bail!("只能重载设备启动配置");
        };
        let relay = relay.resolve(&config, cli.mqtt.is_some())?;
        config.directory = tokio::fs::canonicalize(&config.directory)
            .await
            .context("定位设备身份目录")?;
        ensure!(
            config.directory == self.current.config.directory && self.generation < u64::MAX,
            "重载不能修改客户端数据目录"
        );
        let candidate = Settings::load(config, relay, cli.mqtt, log_path, false).await?;
        Ok((candidate, cli.log))
    }
}

fn snapshot(
    identity: &identity::ActiveIdentity,
    relay: bool,
    generation: u64,
    phase: ConnectionPhase,
) -> ClientStatus {
    ClientStatus {
        phase,
        process_id: Some(std::process::id()),
        config_generation: Some(generation),
        identity_expires_at: Some(identity.identity.expires_at),
        relay_configured: Some(relay),
    }
}

//! 加载同一连接代次的启动配置和设备身份。

use crate::{forward, identity};
use anyhow::{Context, Result};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::time::{sleep, timeout};

const CONTROL_PRECHECK_TIMEOUT: Duration = Duration::from_secs(12);

/// 同一运行代次的连接配置与已验证设备身份
pub(super) struct Settings {
    pub(super) config: identity::Config,
    pub(super) relay: Option<forward::RelayOptions>,
    pub(super) mqtt: Option<forward::MqttOptions>,
    pub(super) active: Arc<identity::ActiveIdentity>,
    pub(super) log_path: PathBuf,
}

impl Settings {
    /// 冷启动时可以用管理员已授权的替换证书恢复到期的部署身份。
    pub(super) async fn start(
        config: identity::Config,
        relay: Option<forward::RelayOptions>,
        mqtt: Option<forward::MqttOptions>,
        log_path: PathBuf,
    ) -> Result<(Self, Option<forward::PreparedControl>)> {
        if matches!(config.source, identity::IdentitySource::Deployment(_))
            && config.saved_identity_expired()?
        {
            let replacement = config
                .prepare_replacement(None, mqtt.is_some())
                .await
                .context("设备证书已过期，请配置管理员授权的同一设备的新证书、私钥和 Tunnel CA")?;
            let candidate =
                Self::with_identity(config, relay, mqtt, log_path, replacement.active())?;
            let connection = timeout(
                CONTROL_PRECHECK_TIMEOUT,
                forward::prepare_control_with_mqtt(
                    &candidate.config,
                    &candidate.active,
                    candidate.relay.as_ref(),
                    candidate.mqtt.as_ref(),
                ),
            )
            .await
            .context("过期设备的候选证书连接预检超时")??;
            candidate.config.commit_replacement(replacement)?;
            return Ok((candidate, Some(connection)));
        }
        let settings = Self::load(config, relay, mqtt, log_path, true).await?;
        Ok((settings, None))
    }

    /// 按启动或重载权限加载身份。重载仅验证现有材料，启动可发起签发
    pub(super) async fn load(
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
        Self::with_identity(config, relay, mqtt, log_path, Arc::new(active))
    }

    pub(super) fn with_identity(
        config: identity::Config,
        relay: Option<forward::RelayOptions>,
        mqtt: Option<forward::MqttOptions>,
        log_path: PathBuf,
        active: Arc<identity::ActiveIdentity>,
    ) -> Result<Self> {
        forward::validate_relay(&active, relay.as_ref())?;
        Ok(Self {
            config,
            relay,
            mqtt,
            active,
            log_path,
        })
    }

    pub(super) fn same_configuration(&self, other: &Self) -> bool {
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
    let expired = config.saved_identity_expired()?;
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
            Err(error) if expired => {
                return Err(error).context("设备证书已过期，请配置管理员授权的同一设备恢复包");
            }
            result => return result,
        }
    }
}

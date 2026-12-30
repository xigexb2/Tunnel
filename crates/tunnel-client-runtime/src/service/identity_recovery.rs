//! 设备身份过期后的恢复等待与签发退避。

use crate::operations::ConnectionPhase;
use std::{future::pending, sync::Arc};
use tokio::{sync::watch, time::sleep};
use tunnel_device_identity::{
    ActiveIdentity, Config, IdentitySource, is_retryable_enrollment_error,
};

use super::RetryBackoff;

/// 有部署根信任时沿用现有签发授权。等待人工处理时继续响应本机运维。
pub(super) async fn recover(
    config: &Config,
    identity: &watch::Sender<Arc<ActiveIdentity>>,
    mqtt: bool,
    phase: &watch::Sender<ConnectionPhase>,
) {
    if !mqtt && matches!(config.source, IdentitySource::EnrollmentRoot(_)) {
        phase.send_replace(ConnectionPhase::RecoveringIdentity);
        tracing::info!(target: "tunnel_console::client", runtime_event = "console.step",
            code = "recovering", "设备证书已过期，正在向网关重新领证");
        let mut backoff = RetryBackoff::default();
        loop {
            match config.ensure_identity().await {
                Ok(active) => {
                    identity.send_replace(Arc::new(active));
                    phase.send_replace(ConnectionPhase::Reconnecting);
                    tracing::info!(target: "tunnel_console::client", runtime_event = "console.step",
                        code = "recovered", "已重新领取设备证书，准备连接网关");
                    return;
                }
                Err(error) if is_retryable_enrollment_error(&error) => {
                    let delay = backoff.next_delay();
                    tracing::warn!(
                        error = %format_args!("{error:#}"),
                        retry_delay_ms = delay.as_millis() as u64,
                        "设备证书已过期，领证入口暂不可用，将按退避间隔重试"
                    );
                    sleep(delay).await;
                }
                Err(error) => {
                    tracing::warn!(error = %format_args!("{error:#}"), "设备身份自动恢复被停止");
                    break;
                }
            }
        }
    }
    phase.send_replace(ConnectionPhase::IdentityExpired);
    if matches!(config.source, IdentitySource::EnrollmentRoot(_)) {
        tracing::warn!("设备重新领证失败，请核对客户端密钥、根证书和设备启用状态后重启");
    } else {
        tracing::warn!("设备证书已过期，请配置管理员授权的同一设备的新证书并执行重载");
    }
    pending().await
}

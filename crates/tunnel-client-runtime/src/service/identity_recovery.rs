//! 设备身份过期后的恢复等待与签发退避。

use crate::{audit, operations::ConnectionPhase};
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
        audit::started(
            "client",
            &config.web_endpoint,
            "identity.recover",
            "reason=expired",
        );
        let mut backoff = RetryBackoff::default();
        loop {
            match config.ensure_identity().await {
                Ok(active) => {
                    identity.send_replace(Arc::new(active));
                    phase.send_replace(ConnectionPhase::Reconnecting);
                    audit::success(
                        "client",
                        &config.web_endpoint,
                        "identity.recover",
                        "certificate=issued",
                    );
                    return;
                }
                Err(error) if is_retryable_enrollment_error(&error) => {
                    let delay = backoff.next_delay();
                    audit::failure(
                        "client",
                        &config.web_endpoint,
                        "identity.recover",
                        "retrying",
                        &format!("retry_delay_ms={} error={error:#}", delay.as_millis()),
                    );
                    sleep(delay).await;
                }
                Err(error) => {
                    audit::failure(
                        "client",
                        &config.web_endpoint,
                        "identity.recover",
                        "failure",
                        &format!("error={error:#}"),
                    );
                    break;
                }
            }
        }
    }
    phase.send_replace(ConnectionPhase::IdentityExpired);
    if matches!(config.source, IdentitySource::EnrollmentRoot(_)) {
        audit::failure(
            "client",
            &config.web_endpoint,
            "identity.recover",
            "expired",
            "reason=reenrollment_unavailable",
        );
    } else {
        audit::failure(
            "client",
            &config.endpoint,
            "identity.recover",
            "expired",
            "reason=manual_replacement_required",
        );
    }
    pending().await
}

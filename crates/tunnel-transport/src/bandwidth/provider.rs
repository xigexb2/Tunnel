//! 为已建立的连接发布提供设备的逐方向默认限速

use std::sync::atomic::{AtomicBool, Ordering};

use tokio::{sync::watch, time::Instant};

use super::{ByteRate, DeviceBandwidthLimits};

pub(super) type RatePolicy = (Option<ByteRate>, Instant);

/// 为选中设备的连接提供可热更新的默认策略
#[derive(Default)]
pub struct ProviderBandwidth {
    pub(super) ingress: ProviderRate,
    pub(super) egress: ProviderRate,
}

impl ProviderBandwidth {
    pub fn limits(&self) -> DeviceBandwidthLimits {
        DeviceBandwidthLimits {
            ingress: self.ingress.current().0,
            egress: self.egress.current().0,
        }
    }

    pub fn replace(&self, limits: DeviceBandwidthLimits) {
        self.ingress.replace(limits.ingress);
        self.egress.replace(limits.egress);
    }
}

pub(super) struct ProviderRate {
    active: AtomicBool,
    policy: watch::Sender<RatePolicy>,
}

impl Default for ProviderRate {
    fn default() -> Self {
        Self {
            active: AtomicBool::new(false),
            policy: watch::channel((None, Instant::now())).0,
        }
    }
}

impl ProviderRate {
    fn replace(&self, rate: Option<ByteRate>) {
        self.policy.send_if_modified(|current| {
            if current.0 == rate {
                return false;
            }
            *current = (rate, Instant::now());
            self.active.store(rate.is_some(), Ordering::Release);
            true
        });
    }

    pub(super) fn active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    pub(super) fn current(&self) -> RatePolicy {
        *self.policy.borrow()
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<RatePolicy> {
        self.policy.subscribe()
    }
}

pub(super) async fn changed(subscription: &mut Option<watch::Receiver<RatePolicy>>) {
    match subscription {
        Some(subscription) => {
            let _ = subscription.changed().await;
        }
        None => std::future::pending().await,
    }
}

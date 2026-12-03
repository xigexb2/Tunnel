//! 托管 XTCP 监听支持后台重建以及首条业务前预热。

use super::VisitRoute;
use crate::p2p::{
    self, Backoff,
    reusable::{MAX_PATHS, Pool},
};
use std::{env, sync::Arc, time::Duration};
use tokio::{
    sync::{RwLockReadGuard, RwLockWriteGuard, Semaphore, watch},
    task::JoinHandle,
    time::{self, MissedTickBehavior},
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::managed_visitors::Kind;

const ENABLE_ENV: &str = "TUNNEL_XTCP_PREWARM";
// 留出设备接收配置回执后由网关写入访问租约的时间。
const START_DELAY: Duration = Duration::from_secs(1);
const CHECK_INTERVAL: Duration = Duration::from_secs(2);
static SLOTS: Semaphore = Semaphore::const_new(8);

enum Negotiation<'a> {
    Primary { _guard: RwLockWriteGuard<'a, ()> },
    Standby { _guard: RwLockReadGuard<'a, ()> },
}

impl<'a> Negotiation<'a> {
    fn start(pool: &'a Pool, fingerprint: &str) -> Option<Self> {
        match pool.path_count(fingerprint) {
            0 => Some(Self::Primary {
                _guard: pool.negotiation.try_write().ok()?,
            }),
            count if count < MAX_PATHS => Some(Self::Standby {
                _guard: pool.negotiation.try_read().ok()?,
            }),
            _ => None,
        }
    }
}

pub(super) struct Supervisor {
    config: Arc<Config>,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
    route: watch::Receiver<Arc<VisitRoute>>,
    task: Option<JoinHandle<()>>,
}

impl Supervisor {
    pub(super) fn start(
        config: &Arc<Config>,
        identity: &watch::Receiver<Arc<ActiveIdentity>>,
        route: &watch::Receiver<Arc<VisitRoute>>,
        pool: &Arc<Pool>,
        backoff: &Arc<Backoff>,
    ) -> Self {
        let mut supervisor = Self {
            config: config.clone(),
            identity: identity.clone(),
            route: route.clone(),
            task: None,
        };
        supervisor.replace(pool, backoff);
        supervisor
    }

    pub(super) fn replace(&mut self, pool: &Arc<Pool>, backoff: &Arc<Backoff>) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let route = self.route.borrow();
        if route.kind == Kind::Xtcp && !route.endpoint.starts_with("http") {
            self.task = Some(tokio::spawn(run(
                self.config.clone(),
                self.identity.clone(),
                self.route.clone(),
                pool.clone(),
                backoff.clone(),
            )));
        }
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn run(
    config: Arc<Config>,
    identity: watch::Receiver<Arc<ActiveIdentity>>,
    route: watch::Receiver<Arc<VisitRoute>>,
    pool: Arc<Pool>,
    backoff: Arc<Backoff>,
) {
    let original = route.borrow().clone();
    if !env::var_os(ENABLE_ENV).is_some_and(|value| value == "1") {
        pool.recovery.notified().await;
    }
    let mut clock = time::interval_at(time::Instant::now() + START_DELAY, CHECK_INTERVAL);
    clock.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let standby_backoff = Backoff::default();
    loop {
        clock.tick().await;
        let route = route.borrow().clone();
        if !route.same_scope(&original) {
            return;
        }
        let identity = identity.borrow().clone();
        if identity.tls.uses_upstream_proxy() {
            continue;
        }
        let fingerprint = tunnel_pki::fingerprint(identity.identity.chain.as_bytes());
        if pool.path_count(&fingerprint) >= MAX_PATHS {
            continue;
        }
        // 并发名额只用于协商，直连成功后让其他映射继续探测。
        let Ok(_permit) = SLOTS.acquire().await else {
            return;
        };
        let Some(negotiation) = Negotiation::start(&pool, &fingerprint) else {
            continue;
        };
        let policy = route.xtcp_retry.unwrap_or_default();
        // 备用路径失败后单独退避，主路径继续承载前台流量。
        let retry = match &negotiation {
            Negotiation::Primary { .. } => &backoff,
            Negotiation::Standby { .. } => &standby_backoff,
        };
        let Ok(mut attempt) = retry.start(route.xtcp_retry) else {
            continue;
        };
        let result = async {
            let direct = p2p::prewarm(
                &route.endpoint,
                (&identity, &identity.trust),
                &route.path,
                route.grant,
                Duration::from_millis(u64::from(policy.direct_timeout_ms)),
                pool.primary_source(&fingerprint),
            )
            .await?;
            pool.warm(direct, &fingerprint, config.as_ref().clone())
                .await
        }
        .await;
        match result {
            Ok(()) => {
                attempt.ready();
            }
            Err(error) => {
                attempt.failed();
                tracing::debug!(path = %route.path, %error, "XTCP 预热暂未建立");
            }
        }
    }
}

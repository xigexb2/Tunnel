//! 托管 XTCP 监听支持后台重建以及首条业务前预热。

use super::VisitRoute;
use crate::p2p::{self, Backoff, reusable::Pool};
use std::{
    env,
    sync::{Arc, LazyLock},
    time::Duration,
};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinHandle,
    time::{self, MissedTickBehavior},
};
use tunnel_device_identity::{ActiveIdentity, Config};
use tunnel_protocol::managed_visitors::Kind;

const ENABLE_ENV: &str = "TUNNEL_XTCP_PREWARM";
// 留出设备接收配置回执后由网关写入访问租约的时间。
const START_DELAY: Duration = Duration::from_secs(1);
const CHECK_INTERVAL: Duration = Duration::from_secs(2);
static SLOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(8)));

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
        if self
            .route
            .borrow()
            .managed
            .as_ref()
            .is_some_and(|entry| entry.kind == Kind::Xtcp && !entry.endpoint.starts_with("http"))
        {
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
    loop {
        clock.tick().await;
        let route = route.borrow().clone();
        if !route.same_scope(&original) {
            return;
        }
        let Some(entry) = route.managed.as_ref() else {
            return;
        };
        let identity = identity.borrow().clone();
        if identity.tls.uses_upstream_proxy() {
            continue;
        }
        let fingerprint = tunnel_pki::fingerprint(identity.identity.chain.as_bytes());
        let Ok(_negotiation) = pool.negotiation.try_write() else {
            continue;
        };
        if pool.contains(&fingerprint).await {
            continue;
        }
        let policy = entry.xtcp_retry.unwrap_or_default();
        let Ok(permit) = SLOTS.clone().try_acquire_owned() else {
            continue;
        };
        let Ok(mut attempt) = backoff.start(policy) else {
            continue;
        };
        let result = async {
            let direct = p2p::prewarm(
                &entry.endpoint,
                (&identity, &config.root),
                &route.path,
                entry.grant,
                Duration::from_millis(u64::from(policy.direct_timeout_ms)),
            )
            .await?;
            pool.warm(direct, fingerprint, config.as_ref().clone(), permit)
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

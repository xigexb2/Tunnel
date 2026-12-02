//! 分页扫描已提交的公网路由，维护有界的健康检查任务。

use super::{
    HealthChecks,
    probe::{ProbeError, probe},
};
use crate::public_ingress::{PublicIngress, work::tcp_mapping};
use anyhow::Result;
use std::{sync::Arc, time::Duration};
use tokio::{
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};
use tunnel_storage::MAX_PUBLIC_BACKENDS;

const MAX_PROBES: usize = 32;
const SCAN_INTERVAL: Duration = Duration::from_secs(1);

impl HealthChecks {
    pub(in crate::public_ingress) async fn run(
        self: Arc<Self>,
        routing: Arc<PublicIngress>,
    ) -> Result<()> {
        if !routing.endpoints.any_configured() {
            return std::future::pending().await;
        }
        let mut tasks = JoinSet::new();
        loop {
            let next_cycle = Instant::now() + SCAN_INTERVAL;
            if let Err(error) = self.scan(&routing, &mut tasks).await {
                tracing::warn!(%error, "刷新公网代理健康检查失败");
            }
            loop {
                tokio::select! {
                    biased;
                    _ = sleep_until(next_cycle) => break,
                    joined = tasks.join_next(), if !tasks.is_empty() => log_join(joined),
                }
            }
        }
    }

    async fn scan(
        self: &Arc<Self>,
        routing: &Arc<PublicIngress>,
        tasks: &mut JoinSet<()>,
    ) -> Result<()> {
        let mut after = String::new();
        loop {
            let routes = routing.state.db.public_routes_for_health(&after).await?;
            let Some(last) = routes.last() else {
                return Ok(());
            };
            after.clone_from(&last.id);
            for scanned in routes {
                if scanned.config.health_check.is_none()
                    || !routing.endpoints.listens(scanned.config.kind)
                    || !self.due(&scanned)
                {
                    continue;
                }
                let reserve = if scanned.config.backends.is_empty() {
                    1
                } else {
                    MAX_PUBLIC_BACKENDS
                };
                while tasks.len() > MAX_PROBES - reserve {
                    log_join(tasks.join_next().await);
                }
                let _guard = routing.state.mapping_gate.read().await;
                let Some(route) = routing
                    .state
                    .db
                    .public_route(&scanned.owner, &scanned.id)
                    .await?
                else {
                    continue;
                };
                // 配置可能在扫描分页后更新，探测必须使用当前已提交的代次。
                if !route.config.enabled
                    || !routing.endpoints.listens(route.config.kind)
                    || !self.due(&route)
                {
                    continue;
                }
                let Some(check) = route.config.health_check.clone() else {
                    continue;
                };
                // 扫描后配置增加成员时，由下一轮按新配置预留检查席位。
                if route.config.members().count() > reserve {
                    continue;
                }
                let route = Arc::new(route);
                let check = Arc::new(check);
                for (index, mut cancelled) in self.begin(&route, &check) {
                    let (checks, routing, route, check) =
                        (self.clone(), routing.clone(), route.clone(), check.clone());
                    tasks.spawn(async move {
                        let deadline = Duration::from_secs(check.timeout_seconds.into());
                        let mut mapping = tcp_mapping(&route, route.config.member(index));
                        mapping.proxy_protocol = route.config.proxy_protocol;
                        let outcome = tokio::select! {
                            biased;
                            _ = &mut cancelled => return,
                            result = timeout(deadline, probe(&routing.state, &mapping, &check, route.config.rewrite_host.as_deref())) => {
                                result.unwrap_or(Err(ProbeError::Timeout))
                            }
                        };
                        checks.finish(&route, &check, index, outcome);
                    });
                }
            }
        }
    }
}

fn log_join(joined: Option<Result<(), tokio::task::JoinError>>) {
    if let Some(Err(error)) = joined {
        tracing::error!(runtime_event = "ingress.health_failed", %error, "公网健康检查任务异常退出");
    }
}

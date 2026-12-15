//! 分页扫描已提交的公网路由，维护有界的健康检查任务。

use super::{
    HealthChecks,
    probe::{ProbeError, probe_public},
};
use crate::public_ingress::PublicIngress;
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
                    || !routing.endpoints.listens_route(&scanned.config)
                    || !self.due(&scanned)
                {
                    continue;
                }
                // 独立 WebSocket 路径使用 targets，多目标数不能只从 backends 推断。
                let reserve = scanned.config.members().count().min(MAX_PUBLIC_BACKENDS);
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
                    || !routing.endpoints.listens_route(&route.config)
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
                // 共享监听仍可服务其他路由，单看端口是否在监听无法确认当前路由仍有授权。
                if !routing
                    .state
                    .db
                    .public_socket_ports_permitted(&route.owner, &route.config)
                    .await?
                {
                    self.invalidate(&route.id);
                    continue;
                }
                let (revoked, _) = routing
                    .state
                    .watch_route(&route.owner, &route.runtime_path())
                    .await;
                let route = Arc::new(route);
                let check = Arc::new(check);
                for (index, mut cancelled) in self.begin(&route, &check) {
                    let mut revoked = revoked.clone();
                    let (checks, routing, route, check) =
                        (self.clone(), routing.clone(), route.clone(), check.clone());
                    tasks.spawn(async move {
                        let deadline = Duration::from_secs(check.timeout_seconds.into());
                        let started = Instant::now();
                        let probe = probe_public(&routing.state, &route, index, &check);
                        let outcome = tokio::select! {
                            biased;
                            _ = &mut cancelled => return,
                            _ = revoked.changed() => return,
                            result = timeout(deadline, probe) => {
                                result.unwrap_or(Err(ProbeError::Timeout))
                            }
                        };
                        checks.finish(&route, &check, index, outcome, started.elapsed());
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

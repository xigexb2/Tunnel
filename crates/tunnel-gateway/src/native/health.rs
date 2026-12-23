//! 原生健康检查独立于业务流量，有界执行并与监听快照共同取消。

use super::NativeIngress;
use crate::public_ingress::{
    HealthSnapshot,
    health::probe::{ProbeError, probe},
};
use anyhow::Result;
use std::{
    sync::{Mutex, MutexGuard},
    time::Duration,
};
use tokio::{
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval, timeout},
};
use tunnel_storage::PublicHealthCheck;

const MAX_PROBES: usize = 32;

pub(super) struct NativeHealth {
    check: PublicHealthCheck,
    members: Mutex<Vec<MemberHealth>>,
}

struct MemberHealth {
    due: Instant,
    running: bool,
    snapshot: HealthSnapshot,
}

impl NativeHealth {
    pub(super) fn new(check: PublicHealthCheck, count: usize) -> Self {
        let members = (0..count)
            .map(|_| MemberHealth {
                due: Instant::now(),
                running: false,
                snapshot: HealthSnapshot::initial("pending"),
            })
            .collect();
        Self {
            check,
            members: Mutex::new(members),
        }
    }

    fn members(&self) -> MutexGuard<'_, Vec<MemberHealth>> {
        self.members
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    /// 使用同一份健康快照剔除故障成员，返回健康组与待检查组的分界。
    pub(super) fn rank(&self, candidates: &mut Vec<usize>) -> usize {
        let members = self.members();
        candidates.retain(|&index| members[index].snapshot.status != "unhealthy");
        candidates.sort_by_key(|&index| members[index].snapshot.preference());
        candidates.partition_point(|&index| members[index].snapshot.status == "healthy")
    }

    fn begin(&self, index: usize) -> bool {
        let mut members = self.members();
        let member = &mut members[index];
        let now = Instant::now();
        if member.running || member.due > now {
            return false;
        }
        member.running = true;
        member.due = now + Duration::from_secs(self.check.interval_seconds.into());
        true
    }
}

impl NativeIngress {
    pub async fn backend_health(&self, owner: &str, path: &str) -> Vec<HealthSnapshot> {
        let listeners = self.listeners.lock().await;
        listeners
            .get(&(owner.to_owned(), path.to_owned()))
            .filter(|entry| !entry.task.is_finished())
            .and_then(|entry| {
                let route = entry.route.borrow();
                let members = route.backends.health.as_ref()?.members();
                Some(members.iter().map(|member| member.snapshot).collect())
            })
            .unwrap_or_default()
    }

    /// 返回当前所有原生监听的健康快照，供故障时间线后台采样使用。
    pub async fn backend_health_routes(&self) -> Vec<(String, String, Vec<HealthSnapshot>)> {
        let listeners = self.listeners.lock().await;
        listeners
            .values()
            .filter(|entry| !entry.task.is_finished())
            .filter_map(|entry| {
                let route = entry.route.borrow();
                let health = route.backends.health.as_ref()?;
                let members = health.members();
                Some((
                    route.owner.to_string(),
                    route.mapping.path.clone(),
                    members.iter().map(|member| member.snapshot).collect(),
                ))
            })
            .collect()
    }

    pub async fn run_health(&self) -> Result<()> {
        if self.config.is_none() {
            return std::future::pending().await;
        }
        let mut tasks = JoinSet::new();
        let mut tick = interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut cursor = 0;
        loop {
            tokio::select! {
                _ = tick.tick(), if tasks.len() < MAX_PROBES => self.scan_health(&mut tasks, &mut cursor).await,
                Some(outcome) = tasks.join_next(), if !tasks.is_empty() => {
                    if let Err(error) = outcome {
                        tracing::error!(%error, "原生健康检查任务异常退出");
                    }
                }
            }
        }
    }

    async fn scan_health(&self, tasks: &mut JoinSet<()>, cursor: &mut usize) {
        let mut routes = {
            let listeners = self.listeners.lock().await;
            listeners
                .values()
                .filter(|entry| !entry.task.is_finished())
                .filter_map(|entry| {
                    let route = entry.route.borrow().clone();
                    route.backends.health.as_ref()?;
                    Some((route, entry.route.subscribe()))
                })
                .collect::<Vec<_>>()
        };
        routes.sort_unstable_by(|(left, _), (right, _)| {
            (&left.owner, &left.mapping.path).cmp(&(&right.owner, &right.mapping.path))
        });
        let mut candidates = routes
            .iter()
            .flat_map(|(route, version)| {
                (0..=route.backends.extra().len()).map(move |index| (route, version, index))
            })
            .collect::<Vec<_>>();
        let count = candidates.len();
        if count == 0 {
            return;
        }
        candidates.rotate_left(*cursor % count);
        for (route, version, index) in candidates {
            if tasks.len() == MAX_PROBES {
                break;
            }
            *cursor = (*cursor + 1) % count;
            let Some(health) = &route.backends.health else {
                continue;
            };
            if !health.begin(index) {
                continue;
            }
            let route = route.clone();
            let mut version = version.clone();
            tasks.spawn(async move {
                let Some(health) = &route.backends.health else {
                    return;
                };
                let mut mapping = route.backends.mapping(&route, index);
                // 探测本身就是目标协议报文，跨协议映射不再执行入口的业务编码。
                let kind = if mapping.native_target_is_udp() { "udp" } else { "tcp" };
                kind.clone_into(&mut mapping.kind);
                mapping.target_protocol = None;
                mapping.target_adapter = None;
                let mut revoked = route.revoked.clone();
                let deadline = Duration::from_secs(health.check.timeout_seconds.into());
                let started = Instant::now();
                let outcome = tokio::select! {
                    biased;
                    _ = version.changed() => None,
                    _ = revoked.changed() => None,
                    result = timeout(deadline, probe(&route.state, &mapping, &health.check, None)) => {
                        Some(result.unwrap_or(Err(ProbeError::Timeout)))
                    },
                };
                let mut members = health.members();
                let member = &mut members[index];
                member.running = false;
                if let Some(outcome) = outcome {
                    member.snapshot.record(&health.check, outcome, started.elapsed());
                }
            });
        }
    }
}

//! 公网健康状态与成员选择使用已发布的路由版本。

use hyper::StatusCode;
use probe::ProbeError;
use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard},
    time::Duration,
};
use tokio::{sync::oneshot, time::Instant};
use tunnel_storage::{PublicHealthCheck, PublicRoute};

pub(crate) mod probe;
mod response;
mod scheduler;
mod udp;

#[derive(Default)]
pub(super) struct HealthChecks {
    routes: Mutex<HashMap<String, RouteState>>,
}

struct RouteState {
    revision: i64,
    cursor: usize,
    members: Vec<Option<Entry>>,
}

struct Entry {
    next: Instant,
    cancel: Option<oneshot::Sender<()>>,
    outcome: HealthSnapshot,
}

impl RouteState {
    fn new(route: &PublicRoute) -> Self {
        Self {
            revision: route.revision,
            cursor: 0,
            members: std::iter::repeat_with(|| None)
                .take(route.config.members().count())
                .collect(),
        }
    }
}

#[derive(Clone, Copy, serde::Serialize)]
pub struct HealthSnapshot {
    pub status: &'static str,
    pub checked_at_ms: Option<i64>,
    pub consecutive_failures: u16,
    pub consecutive_successes: u16,
    pub latency_ms: Option<u32>,
    pub reason: Option<&'static str>,
    pub http_status: Option<u16>,
}

impl HealthSnapshot {
    pub(crate) fn initial(status: &'static str) -> Self {
        Self {
            status,
            checked_at_ms: None,
            consecutive_failures: 0,
            consecutive_successes: 0,
            latency_ms: None,
            reason: None,
            http_status: None,
        }
    }

    pub(crate) fn preference(self) -> u8 {
        match self.status {
            "healthy" => 0,
            "unhealthy" => 2,
            _ => 1,
        }
    }
}

impl HealthChecks {
    pub(super) fn snapshot(&self, route: &PublicRoute, listening: bool) -> HealthSnapshot {
        if let Some(status) = initial_status(route, listening) {
            return status;
        }
        self.entries()
            .get(&route.id)
            .filter(|entry| entry.revision == route.revision)
            .and_then(|entry| {
                entry
                    .members
                    .iter()
                    .map(member_snapshot)
                    .min_by_key(|status| status.preference())
            })
            .unwrap_or_else(|| HealthSnapshot::initial("pending"))
    }

    pub(super) fn member_statuses(
        &self,
        route: &PublicRoute,
        listening: bool,
    ) -> Vec<HealthSnapshot> {
        let count = route.config.members().count();
        if let Some(status) = initial_status(route, listening) {
            return vec![status; count];
        }
        self.entries()
            .get(&route.id)
            .filter(|entry| entry.revision == route.revision)
            .map_or_else(
                || vec![HealthSnapshot::initial("pending"); count],
                |entry| entry.members.iter().map(member_snapshot).collect(),
            )
    }

    pub(super) fn candidates(
        &self,
        route: &PublicRoute,
        online: impl Fn(&str) -> bool,
    ) -> Vec<usize> {
        if route.config.backends.is_empty() {
            return (self.snapshot(route, true).status != "unhealthy")
                .then_some(0)
                .into_iter()
                .collect();
        }
        let mut entries = self.entries();
        let entry = Self::current(&mut entries, route);
        let mut picked = Vec::with_capacity(entry.members.len());
        // 同一优先级按每条路由独立轮询，优先使用已通过健康检查的成员。
        for preference in 0..2 {
            let start = picked.len();
            picked.extend(
                route
                    .config
                    .members()
                    .enumerate()
                    .filter_map(|(index, (device, _))| {
                        (online(device)
                            && member_snapshot(&entry.members[index]).preference() == preference)
                            .then_some(index)
                    }),
            );
            let added = &mut picked[start..];
            if !added.is_empty() {
                added.rotate_left(entry.cursor % added.len());
            }
        }
        entry.cursor = entry.cursor.wrapping_add(1);
        picked
    }

    fn current<'a>(
        routes: &'a mut HashMap<String, RouteState>,
        route: &PublicRoute,
    ) -> &'a mut RouteState {
        let entry = routes
            .entry(route.id.clone())
            .or_insert_with(|| RouteState::new(route));
        if entry.revision != route.revision {
            *entry = RouteState::new(route);
        }
        entry
    }

    pub(super) fn invalidate(&self, id: &str) {
        // 移除代次时丢弃发送端，立即唤醒并取消该代次的在途检查。
        self.entries().remove(id);
    }

    fn entries(&self) -> MutexGuard<'_, HashMap<String, RouteState>> {
        self.routes
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn due(&self, route: &PublicRoute) -> bool {
        self.entries().get(&route.id).is_none_or(|entry| {
            entry.revision != route.revision || entry.members.iter().any(member_due)
        })
    }

    fn begin(
        &self,
        route: &PublicRoute,
        check: &PublicHealthCheck,
    ) -> Vec<(usize, oneshot::Receiver<()>)> {
        let mut routes = self.entries();
        let entry = Self::current(&mut routes, route);
        let next = Instant::now() + Duration::from_secs(check.interval_seconds.into());
        entry
            .members
            .iter_mut()
            .enumerate()
            .filter_map(|(index, member)| {
                if !member_due(member) {
                    return None;
                }
                let (send, receive) = oneshot::channel();
                *member = Some(Entry {
                    next,
                    cancel: Some(send),
                    outcome: member_snapshot(member),
                });
                Some((index, receive))
            })
            .collect()
    }

    fn finish(
        &self,
        route: &PublicRoute,
        check: &PublicHealthCheck,
        index: usize,
        result: Result<Option<StatusCode>, ProbeError>,
        elapsed: Duration,
    ) {
        let mut routes = self.entries();
        let Some(entry) = routes
            .get_mut(&route.id)
            .filter(|entry| entry.revision == route.revision)
            .and_then(|entry| entry.members[index].as_mut())
        else {
            return;
        };
        entry.cancel = None;
        entry.outcome.record(check, result, elapsed);
    }
}

fn initial_status(route: &PublicRoute, listening: bool) -> Option<HealthSnapshot> {
    if !route.config.enabled {
        return Some(HealthSnapshot::initial("paused"));
    }
    if route.config.health_check.is_none() {
        return Some(HealthSnapshot::initial("disabled"));
    }
    if !listening {
        return Some(HealthSnapshot::initial("waiting_for_listener"));
    }
    None
}

fn member_snapshot(member: &Option<Entry>) -> HealthSnapshot {
    member
        .as_ref()
        .map_or(HealthSnapshot::initial("pending"), |entry| entry.outcome)
}

fn member_due(member: &Option<Entry>) -> bool {
    // 撤权会直接取消在途探测，不将其计为失败。接收端已释放时允许下个周期重新调度。
    member.as_ref().is_none_or(|entry| {
        entry.cancel.as_ref().is_none_or(oneshot::Sender::is_closed) && entry.next <= Instant::now()
    })
}

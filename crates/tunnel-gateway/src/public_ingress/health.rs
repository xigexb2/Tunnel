//! 公网健康检查通过已认证提供端的固定目标执行，不占用业务流量与会话统计。

use super::{PublicIngress, work::tcp_mapping};
use crate::{relay::lifetime, request_work};
use anyhow::Result;
use http_body_util::Empty;
use hyper::{
    Request, StatusCode,
    body::Bytes,
    client::conn::http1,
    header::{CONNECTION, HOST},
};
use hyper_util::rt::TokioIo;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::{
    io::{duplex, split},
    sync::oneshot,
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};
use tunnel_protocol::Kind;
use tunnel_storage::{MAX_PUBLIC_BACKENDS, PublicHealthCheck, PublicHealthKind, PublicRoute};

const MAX_PROBES: usize = 32;
const SCAN_INTERVAL: Duration = Duration::from_secs(1);
const MAX_RESPONSE_HEAD: usize = 16 * 1024;
const MAX_RESPONSE_HEADERS: usize = 64;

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

#[derive(Clone, Copy)]
pub struct HealthSnapshot {
    pub status: &'static str,
    pub checked_at_ms: Option<i64>,
    pub consecutive_failures: u16,
    pub reason: Option<&'static str>,
    pub http_status: Option<u16>,
}

impl HealthSnapshot {
    fn initial(status: &'static str) -> Self {
        Self {
            status,
            checked_at_ms: None,
            consecutive_failures: 0,
            reason: None,
            http_status: None,
        }
    }

    fn preference(self) -> u8 {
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
        let current = &mut entry.outcome;
        current.checked_at_ms = Some(tunnel_session::history::now_ms());
        match result {
            Ok(status) => {
                current.status = "healthy";
                current.consecutive_failures = 0;
                current.reason = None;
                current.http_status = status.map(|status| status.as_u16());
            }
            Err(error) => {
                current.consecutive_failures = current.consecutive_failures.saturating_add(1);
                current.status = if current.consecutive_failures >= check.failure_threshold {
                    "unhealthy"
                } else {
                    "degraded"
                };
                let (reason, status) = error.diagnostic();
                current.reason = Some(reason);
                current.http_status = status;
            }
        }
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
    member
        .as_ref()
        .is_none_or(|entry| entry.cancel.is_none() && entry.next <= Instant::now())
}

impl HealthChecks {
    pub(super) async fn run(self: Arc<Self>, routing: Arc<PublicIngress>) -> Result<()> {
        if !routing.endpoints.any_listening() {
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
                        let outcome = tokio::select! {
                            biased;
                            _ = &mut cancelled => return,
                            result = timeout(deadline, probe(&routing, &route, &check, index)) => {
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
        tracing::error!(%error, "公网健康检查任务异常退出");
    }
}

enum ProbeError {
    Timeout,
    Backend,
    HttpResponse,
    HttpStatus(StatusCode),
}

impl ProbeError {
    fn diagnostic(self) -> (&'static str, Option<u16>) {
        match self {
            Self::Timeout => ("timeout", None),
            Self::Backend => ("backend_connection_failed", None),
            Self::HttpResponse => ("invalid_http_response", None),
            Self::HttpStatus(status) => ("unexpected_http_status", Some(status.as_u16())),
        }
    }
}

async fn probe(
    routing: &PublicIngress,
    route: &PublicRoute,
    check: &PublicHealthCheck,
    index: usize,
) -> Result<Option<StatusCode>, ProbeError> {
    let backend = route.config.member(index);
    let (bound, _) = request_work(
        &routing.state,
        &tcp_mapping(route, backend),
        Kind::Tcp,
        false,
        false,
    )
    .await
    .map_err(|_| ProbeError::Backend)?;
    if check.kind == PublicHealthKind::Tcp {
        return Ok(None);
    }
    let (stream, bridge) = duplex(MAX_RESPONSE_HEAD);
    let (read, write) = split(bridge);
    let response = probe_http(stream, route, check, backend.1);
    tokio::pin!(response);
    tokio::select! {
        biased;
        _ = bound.device_use.cancelled() => Err(ProbeError::Backend),
        _ = tokio::time::sleep(lifetime(bound.expires)) => Err(ProbeError::Backend),
        status = &mut response => status.map(Some),
        _ = tunnel_transport::stream_bridge_metered(bound.socket, read, write, |_| {}, |_| {}) => {
            // 桥已关闭输入端，但完整响应头可能仍在缓冲区中。
            response.await.map(Some)
        }
    }
}

async fn probe_http(
    stream: tokio::io::DuplexStream,
    route: &PublicRoute,
    check: &PublicHealthCheck,
    target: std::net::SocketAddr,
) -> Result<StatusCode, ProbeError> {
    let host = route
        .config
        .rewrite_host
        .clone()
        .unwrap_or_else(|| target.to_string());
    let mut request = Request::get(check.path.as_deref().unwrap_or("/"))
        .header(HOST, host)
        .header(CONNECTION, "close");
    for (name, value) in &check.headers {
        request = request.header(name, value);
    }
    let request = request
        .body(Empty::<Bytes>::new())
        .map_err(|_| ProbeError::HttpResponse)?;
    let (mut sender, connection) = http1::Builder::new()
        .max_buf_size(MAX_RESPONSE_HEAD)
        .max_headers(MAX_RESPONSE_HEADERS)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| ProbeError::HttpResponse)?;
    let response = sender.send_request(request);
    tokio::pin!(response);
    // 只确认最终响应头；丢弃连接驱动立即关闭探测链路。
    let response = tokio::select! {
        biased;
        result = &mut response => result,
        _ = connection => response.await,
    }
    .map_err(|_| ProbeError::HttpResponse)?;
    let status = response.status();
    if status.is_success() {
        Ok(status)
    } else {
        Err(ProbeError::HttpStatus(status))
    }
}

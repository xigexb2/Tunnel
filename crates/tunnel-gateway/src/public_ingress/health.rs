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
use tunnel_storage::{PublicHealthCheck, PublicHealthKind, PublicRoute};

const MAX_PROBES: usize = 32;
const SCAN_INTERVAL: Duration = Duration::from_secs(1);
const MAX_RESPONSE_HEAD: usize = 16 * 1024;
const MAX_RESPONSE_HEADERS: usize = 64;

#[derive(Default)]
pub(super) struct HealthChecks {
    routes: Mutex<HashMap<String, Entry>>,
}

struct Entry {
    revision: i64,
    next: Instant,
    cancel: Option<oneshot::Sender<()>>,
    outcome: HealthSnapshot,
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
}

impl HealthChecks {
    pub(super) fn snapshot(&self, route: &PublicRoute, listening: bool) -> HealthSnapshot {
        if !route.config.enabled {
            return HealthSnapshot::initial("paused");
        }
        if route.config.health_check.is_none() {
            return HealthSnapshot::initial("disabled");
        }
        if !listening {
            return HealthSnapshot::initial("waiting_for_listener");
        }
        self.entries()
            .get(&route.id)
            .filter(|entry| entry.revision == route.revision)
            .map_or(HealthSnapshot::initial("pending"), |entry| entry.outcome)
    }

    pub(super) fn invalidate(&self, id: &str) {
        // 移除代次时丢弃发送端，立即唤醒并取消该代次的在途检查。
        self.entries().remove(id);
    }

    fn entries(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.routes
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn due(&self, route: &PublicRoute) -> bool {
        self.entries().get(&route.id).is_none_or(|entry| {
            entry.revision != route.revision
                || (entry.cancel.is_none() && entry.next <= Instant::now())
        })
    }

    fn begin(&self, route: &PublicRoute, check: &PublicHealthCheck) -> oneshot::Receiver<()> {
        let (send, receive) = oneshot::channel();
        let mut routes = self.entries();
        let outcome = routes
            .get(&route.id)
            .filter(|entry| entry.revision == route.revision)
            .map_or(HealthSnapshot::initial("pending"), |entry| entry.outcome);
        routes.insert(
            route.id.clone(),
            Entry {
                revision: route.revision,
                next: Instant::now() + Duration::from_secs(check.interval_seconds.into()),
                cancel: Some(send),
                outcome,
            },
        );
        receive
    }

    fn finish(
        &self,
        route: &PublicRoute,
        check: &PublicHealthCheck,
        result: Result<Option<StatusCode>, ProbeError>,
    ) {
        let mut routes = self.entries();
        let Some(entry) = routes.get_mut(&route.id) else {
            return;
        };
        if entry.revision != route.revision {
            return;
        }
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
                if tasks.len() >= MAX_PROBES {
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
                let mut cancelled = self.begin(&route, &check);
                let checks = self.clone();
                let routing = routing.clone();
                tasks.spawn(async move {
                    let deadline = Duration::from_secs(check.timeout_seconds.into());
                    let outcome = tokio::select! {
                        biased;
                        _ = &mut cancelled => return,
                        result = timeout(deadline, probe(&routing, &route, &check)) => {
                            result.unwrap_or(Err(ProbeError::Timeout))
                        }
                    };
                    checks.finish(&route, &check, outcome);
                });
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
) -> Result<Option<StatusCode>, ProbeError> {
    let (bound, _) = request_work(&routing.state, &tcp_mapping(route), Kind::Tcp, false, false)
        .await
        .map_err(|_| ProbeError::Backend)?;
    if check.kind == PublicHealthKind::Tcp {
        return Ok(None);
    }
    let (stream, bridge) = duplex(MAX_RESPONSE_HEAD);
    let (read, write) = split(bridge);
    let response = probe_http(stream, route, check);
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
) -> Result<StatusCode, ProbeError> {
    let host = route
        .config
        .rewrite_host
        .clone()
        .unwrap_or_else(|| route.config.target.to_string());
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

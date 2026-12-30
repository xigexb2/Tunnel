//! 管理进程生命周期内的运维采样。采样周期固定，请求查询复用同一份快照。

mod request;
mod resources;
mod throughput;

use axum::{
    Extension, Json, Router,
    extract::{MatchedPath, Query, Request, State as AppState},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::get,
};
use serde::{Deserialize, Serialize};
use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    time::{Duration, Instant},
};
use tokio::{
    task,
    time::{self, MissedTickBehavior},
};
use tunnel_session::{State, history::now_ms, metrics::RuntimeMetrics};

use crate::ApiError;
use request::{RequestReport, Requests};
use resources::{Resources, Sampler};
use throughput::{Gateway, Throughput, ThroughputReport};

const MAX_MINUTES: u64 = 1440;
const BUCKET_SECONDS: u64 = 10;
const RETAINED_BUCKETS: u64 = MAX_MINUTES * 60 / BUCKET_SECONDS + 1;
const MAX_TREND_POINTS: u64 = 72;
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);

struct Runtime {
    started: Instant,
    started_at_ms: i64,
    requests: Mutex<Requests>,
    latest: Mutex<Latest>,
}

#[derive(Default)]
struct Latest {
    observed: Option<Observation>,
    throughput: Throughput,
}

struct Observation {
    elapsed: Duration,
    resources: Resources,
    gateway: Gateway,
    database_ready: bool,
}

struct Window {
    origin_ms: i64,
    first_bucket: u64,
    bucket_count: u64,
    buckets_per_point: u64,
}

impl Window {
    fn new(origin_ms: i64, elapsed: Duration, minutes: u64) -> Self {
        let last = elapsed.as_secs() / BUCKET_SECONDS;
        let first_bucket = elapsed.as_secs().saturating_sub(minutes * 60) / BUCKET_SECONDS;
        let bucket_count = last - first_bucket + 1;
        Self {
            origin_ms,
            first_bucket,
            bucket_count,
            buckets_per_point: bucket_count.div_ceil(MAX_TREND_POINTS),
        }
    }

    fn covers(&self, bucket: u64) -> bool {
        (self.first_bucket..self.first_bucket + self.bucket_count).contains(&bucket)
    }

    fn point_index(&self, bucket: u64) -> usize {
        ((bucket - self.first_bucket) / self.buckets_per_point) as usize
    }

    fn points(&self) -> impl ExactSizeIterator<Item = i64> + '_ {
        (0..self.bucket_count.div_ceil(self.buckets_per_point) as usize).map(|index| {
            let bucket = (index as u64 * self.buckets_per_point) + self.first_bucket;
            self.origin_ms + (bucket * BUCKET_SECONDS * 1000) as i64
        })
    }

    fn bucket_seconds(&self) -> u64 {
        BUCKET_SECONDS * self.buckets_per_point
    }
}

#[derive(Deserialize)]
struct RuntimeQuery {
    minutes: Option<u64>,
}

#[derive(Serialize)]
struct RuntimeReport {
    sampled_at_ms: i64,
    uptime_seconds: u64,
    health: &'static str,
    database_ready: bool,
    resources: Resources,
    gateway: Gateway,
    requests: RequestReport,
    throughput: ThroughputReport,
}

pub(crate) fn route() -> Router<Arc<State>> {
    Router::new().route("/api/v1/monitoring/runtime", get(report))
}

pub(crate) fn attach(router: Router<Arc<State>>, state: &Arc<State>) -> Router<Arc<State>> {
    let runtime = Arc::new(Runtime {
        started: Instant::now(),
        started_at_ms: now_ms(),
        requests: Mutex::default(),
        latest: Mutex::default(),
    });
    tokio::spawn(collect(Arc::downgrade(&runtime), Arc::downgrade(state)));
    router
        .route_layer(middleware::from_fn_with_state(runtime.clone(), observe))
        .layer(Extension(runtime))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn observe(
    AppState(runtime): AppState<Arc<Runtime>>,
    request: Request,
    next: Next,
) -> Response {
    let Some(route) = request.extensions().get::<MatchedPath>().cloned() else {
        return next.run(request).await;
    };
    let path = route.as_str();
    if !path.starts_with("/api/v1/") {
        return next.run(request).await;
    }
    // 日志页面自身的自动刷新不产生新的访问记录，其他管理请求均使用路由模板。
    let record = request.method() != axum::http::Method::GET || path != "/api/v1/system-logs";
    let tracked = !path.starts_with("/api/v1/monitoring/")
        && !path.starts_with("/api/v1/operations/")
        && !path.starts_with("/api/v1/system-logs")
        && path != "/api/v1/events"
        && !path.ends_with("/logs/events");
    let method = request.method().clone();
    let start = Instant::now();
    let response = next.run(request).await;
    let micros = start.elapsed().as_micros().try_into().unwrap_or(u64::MAX);
    let status = response.status().as_u16();
    // 时间戳在锁内获取，多个请求并发完成时分桶序号保持递增。
    if tracked {
        lock(&runtime.requests).record(runtime.started.elapsed().as_secs(), status, micros);
    }
    if record || status >= 400 {
        let verb = match method.as_str() {
            name @ ("GET" | "PUT" | "POST" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS") => name,
            _ => "OTHER",
        };
        tunnel_logging::runtime::global().record_api(verb, path, status, micros);
    }
    response
}

async fn collect(runtime: Weak<Runtime>, state: Weak<State>) {
    let cadence = Duration::from_secs(BUCKET_SECONDS);
    let mut ticker = time::interval(cadence);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut sampler = Sampler::default();
    loop {
        ticker.tick().await;
        let (Some(runtime), Some(state)) = (runtime.upgrade(), state.upgrade()) else {
            return;
        };
        let sample = task::spawn_blocking(move || {
            let resources = sampler.sample();
            (sampler, resources)
        });
        let (resource_result, gateway, database) = tokio::join!(
            sample,
            state.runtime_metrics(),
            time::timeout(PROBE_TIMEOUT, state.db.probe_notifications_database()),
        );
        let resources;
        (sampler, resources) = resource_result.unwrap_or_default();
        let now = Instant::now();
        let mut latest = lock(&runtime.latest);
        latest.throughput.record(runtime.started, now, &gateway);
        latest.observed = Some(Observation {
            elapsed: now.duration_since(runtime.started),
            resources,
            gateway: Gateway::from(&gateway),
            database_ready: matches!(database, Ok(Ok(()))),
        });
    }
}

async fn report(
    Extension(runtime): Extension<Arc<Runtime>>,
    Query(query): Query<RuntimeQuery>,
) -> Result<Json<RuntimeReport>, ApiError> {
    let minutes = query.minutes.unwrap_or(60);
    if !(1..=MAX_MINUTES).contains(&minutes) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "监控范围必须介于 1 至 1440 分钟",
        ));
    }
    let (window, requests) = {
        let requests = lock(&runtime.requests);
        let window = Window::new(runtime.started_at_ms, runtime.started.elapsed(), minutes);
        let snapshot = requests.snapshot(&window);
        (window, snapshot)
    };
    let (sampled, resources, gateway, database_ready, throughput) = {
        let latest = lock(&runtime.latest);
        let (sampled, resources, gateway, database_ready) = latest
            .observed
            .as_ref()
            .map(|sample| {
                (
                    sample.elapsed,
                    sample.resources.clone(),
                    sample.gateway.clone(),
                    sample.database_ready,
                )
            })
            // 首次采样前，角色授权已成功查库。其他采样项目维持空值。
            .unwrap_or_else(|| {
                (
                    runtime.started.elapsed(),
                    Resources::default(),
                    Gateway::from(&RuntimeMetrics::default()),
                    true,
                )
            });
        (
            sampled,
            resources,
            gateway,
            database_ready,
            latest.throughput.report(&window),
        )
    };
    Ok(Json(RuntimeReport {
        sampled_at_ms: runtime.started_at_ms + sampled.as_millis() as i64,
        uptime_seconds: runtime.started.elapsed().as_secs(),
        health: if database_ready { "ready" } else { "degraded" },
        database_ready,
        resources,
        gateway,
        requests: requests.report(&window),
        throughput,
    }))
}

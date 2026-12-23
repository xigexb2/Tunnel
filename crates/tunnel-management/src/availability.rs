//! 复用原生主动健康检查生成有界可用性时间线。

use crate::{Api, ApiError, auth, failure};
use axum::{
    Extension, Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde_json::json;
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};
use tunnel_authorization::Permission;
use tunnel_availability::{AvailabilityStatus, ProbeSample, Timeline, availability_percent};
use tunnel_gateway::{HealthSnapshot, NativeIngress};
use tunnel_session::State;

struct StoredTimeline {
    timeline: Timeline,
    last_checked_ms: Option<i64>,
    last_access: Instant,
}

static TIMELINES: LazyLock<Mutex<HashMap<(String, String), StoredTimeline>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// 时间线只保留在管理进程内存中，限制租户不断创建路径时的状态增长。
const MAX_TIMELINES: usize = 1024;
/// 长时间没有查询的路径不再占用时间线缓存，下一次查询会从当前健康快照重新开始。
const TIMELINE_IDLE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

pub(super) fn router() -> Router<Arc<State>> {
    Router::new().route("/api/v1/availability/{*path}", get(read))
}

async fn read(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Path(path): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let path = format!("/{path}");
    state
        .db
        .mapping(&account.username, &path)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "映射不存在"))?;
    let snapshots = native.backend_health(&account.username, &path).await;
    let mut store = TIMELINES.lock().unwrap_or_else(|error| error.into_inner());
    let now = Instant::now();
    store.retain(|_, item| now.saturating_duration_since(item.last_access) < TIMELINE_IDLE_TTL);
    let key = (account.username.clone(), path.clone());
    if !store.contains_key(&key) {
        while store.len() >= MAX_TIMELINES {
            let Some(oldest) = store
                .iter()
                .min_by_key(|(_, item)| item.last_access)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            store.remove(&oldest);
        }
    }
    let item = store.entry(key).or_insert_with(|| StoredTimeline {
        timeline: Timeline::new(512, 128),
        last_checked_ms: None,
        last_access: now,
    });
    item.last_access = now;
    for snapshot in snapshots {
        record_snapshot(item, snapshot);
    }
    let samples: Vec<_> = item.timeline.samples().cloned().collect();
    let incidents: Vec<_> = item.timeline.incidents().cloned().collect();
    Ok(Json(json!({
        "path": path,
        "status": format!("{:?}", item.timeline.current()).to_ascii_lowercase(),
        "availability_percent": availability_percent(&samples, std::time::Duration::from_secs(86_400)),
        "samples": samples,
        "incidents": incidents,
    })))
}

fn record_snapshot(store: &mut StoredTimeline, snapshot: HealthSnapshot) {
    let Some(checked_at_ms) = snapshot.checked_at_ms else {
        return;
    };
    if store.last_checked_ms == Some(checked_at_ms) {
        return;
    }
    store.last_checked_ms = Some(checked_at_ms);
    let status = match snapshot.status {
        "healthy" => AvailabilityStatus::Up,
        "unhealthy" => AvailabilityStatus::Down,
        _ => AvailabilityStatus::Unknown,
    };
    store.timeline.record(ProbeSample {
        at_unix: checked_at_ms / 1000,
        status,
        latency_ms: snapshot.latency_ms,
        detail: snapshot.reason.unwrap_or(snapshot.status).to_owned(),
    });
}

//! 管理员端口池分页和筛选入口

use super::{
    allowed_ranges, not_found,
    port_probe::{
        CheckedEntry, INTERVAL_SECONDS, PROBE_GATE, PortPoolProbe, Probe, merge_compat_usage,
    },
};
use crate::{Api, ApiError, auth, failure};
use axum::{
    Extension, Json,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::{NativeIngress, PublicEndpoints};
use tunnel_session::State;
use tunnel_storage::{Database, PortPoolFilter};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PageQuery {
    page: Option<u32>,
    page_size: Option<u32>,
    group_id: Option<String>,
    endpoint_id: Option<String>,
    port: Option<String>,
    keyword: Option<String>,
    status: Option<String>,
    occupation: Option<String>,
}

pub(super) async fn list(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    headers: HeaderMap,
    Extension(monitor): Extension<PortPoolProbe>,
    Query(query): Query<PageQuery>,
) -> Api {
    auth(&state, &headers, Permission::Accounts).await?;
    let page = query.page.unwrap_or(1);
    let page_size = crate::list_page_size(query.page_size);
    let filter = PortPoolFilter {
        group_id: query.group_id.as_deref().unwrap_or_default(),
        endpoint_id: query.endpoint_id.as_deref().unwrap_or_default(),
        port: query.port.as_deref().unwrap_or_default(),
        keyword: query.keyword.as_deref().unwrap_or_default().trim(),
        status: query.status.as_deref().unwrap_or_default(),
        occupation: query.occupation.as_deref().unwrap_or_default(),
    };
    if page == 0 || !(1..=100).contains(&page_size) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "每页须为 1 到 100 个端口",
        ));
    }
    if !filter.is_valid() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "端口筛选参数无效"));
    }

    // 映射及端口池写入共用此锁，避免总数、页面与占用状态来自不同变更。
    let _guard = state.mapping_gate.read().await;
    let db = &state.db;
    let (groups, providers) =
        tokio::try_join!(db.port_groups(), db.port_providers()).map_err(failure)?;
    let (page, total, entries) =
        checked_page(db, page, page_size, filter, (&monitor, &native, &endpoints)).await?;
    Ok(Json(json!({
        "groups": groups, "entries": entries, "required": true, "providers": providers,
        "probe_interval_seconds": INTERVAL_SECONDS,
        "allowed_ranges": allowed_ranges(&native),
        "page": page, "page_size": page_size, "total": total,
    })))
}

async fn checked_page(
    db: &Database,
    page: u32,
    page_size: u32,
    filter: PortPoolFilter<'_>,
    (monitor, native, endpoints): (&PortPoolProbe, &NativeIngress, &PublicEndpoints),
) -> Result<(u32, usize, Vec<CheckedEntry>), ApiError> {
    let compat = native.compat_port_occupation();
    if filter.occupation.is_empty() && (filter.keyword.is_empty() || compat.is_empty()) {
        let (page, total, entries) = db
            .port_pool_page(page, page_size, filter)
            .await
            .map_err(failure)?;
        let entries = monitor
            .checks(native, endpoints, entries)
            .await
            .map_err(failure)?;
        return Ok((page as u32, total as usize, entries));
    }
    let mut entries = db.port_pool_entries().await.map_err(failure)?;
    merge_compat_usage(&mut entries, &compat);
    let filtered = entries
        .into_iter()
        .filter(|entry| filter.matches_entry(entry))
        .collect();
    let mut checked = monitor
        .checks(native, endpoints, filtered)
        .await
        .map_err(failure)?;
    if !filter.occupation.is_empty() {
        checked.retain(|entry| entry.matches(filter.occupation));
    }
    let total = checked.len();
    let size = page_size as usize;
    let page = page.min(total.div_ceil(size).max(1) as u32);
    let entries = checked
        .into_iter()
        .skip((page as usize - 1) * size)
        .take(size)
        .collect();
    Ok((page, total, entries))
}

pub(super) async fn test_port(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(endpoints): Extension<PublicEndpoints>,
    headers: HeaderMap,
    Extension(monitor): Extension<PortPoolProbe>,
    Path(port): Path<u16>,
) -> Api {
    auth(&state, &headers, Permission::Accounts).await?;
    let _guard = state.mapping_gate.read().await;
    let mut entry = state
        .db
        .port_pool_entry(port)
        .await
        .map_err(failure)?
        .ok_or_else(|| not_found("端口未登记"))?;
    merge_compat_usage(
        std::slice::from_mut(&mut entry),
        &native.compat_port_occupation(),
    );
    let _probe = PROBE_GATE.lock().await;
    let probe = Probe::snapshot(&native, &endpoints).await;
    let remote = monitor.remote_snapshot(std::slice::from_ref(&entry)).await;
    let checked = probe.check_remote(entry, &remote).map_err(failure)?;
    monitor.remember(std::slice::from_ref(&checked)).await;
    Ok(Json(json!(checked)))
}

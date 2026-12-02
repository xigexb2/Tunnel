//! 管理员端口池分页和筛选入口

use super::{allowed_ranges, socket_resource_ports};
use crate::{Api, ApiError, auth, failure};
use axum::{
    Extension, Json,
    extract::{Query, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_gateway::{NativeIngress, PublicEndpoints};
use tunnel_session::State;
use tunnel_storage::PortPoolFilter;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PageQuery {
    page: Option<u32>,
    page_size: Option<u32>,
    group_id: Option<String>,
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
    Query(query): Query<PageQuery>,
) -> Api {
    auth(&state, &headers, Permission::Accounts).await?;
    let page = query.page.unwrap_or(1);
    let page_size = query.page_size.unwrap_or(10);
    let filter = PortPoolFilter {
        group_id: query.group_id.as_deref().unwrap_or_default(),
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

    // 映射及端口池写入共用此锁，避免总数、页面与占用状态来自不同变更
    let _guard = state.mapping_gate.read().await;
    let db = &state.db;
    let (groups, (page, total, entries), providers) = tokio::try_join!(
        db.port_groups(),
        db.port_pool_page(page, page_size, filter),
        db.port_providers(),
    )
    .map_err(failure)?;
    Ok(Json(json!({
        "groups": groups, "entries": entries, "required": true, "providers": providers,
        "allowed_ranges": allowed_ranges(&native),
        "route_ports": socket_resource_ports(&endpoints).into_iter().flatten().collect::<Vec<_>>(),
        "page": page, "page_size": page_size, "total": total,
    })))
}

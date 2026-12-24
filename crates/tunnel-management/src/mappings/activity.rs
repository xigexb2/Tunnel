//! 按管理账号查询在用链路并控制单条连接。

use crate::{
    Api, ApiError, auth,
    bandwidth::validate_rates,
    role_permissions::{self, RolePermissions},
    write_guard,
};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, put},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_protocol::bandwidth::DeviceBandwidthLimits;
use tunnel_session::{
    ActiveLinkFilter, ActiveLinkKind, ActiveLinkSnapshot, ActiveLinkUpdate, State, history::now_ms,
};
use uuid::Uuid;

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/active-links", get(list))
        .route("/api/v1/active-links/{id}", get(detail).delete(disconnect))
        .route("/api/v1/active-links/{id}/bandwidth", put(set_bandwidth))
        .layer(DefaultBodyLimit::max(1024))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filters {
    #[serde(default)]
    keyword: String,
    path: Option<String>,
    client: Option<String>,
    provider: Option<String>,
    visitor: Option<String>,
    kind: Option<ActiveLinkKind>,
    page: Option<u32>,
    page_size: Option<u32>,
}

async fn list(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Query(filters): Query<Filters>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let grants = role_permissions::effective(&permissions, &account).await;
    let page = filters.page.unwrap_or(1);
    let page_size = filters.page_size.unwrap_or(10);
    if page == 0
        || !(1..=100).contains(&page_size)
        || filters.keyword.len() > 256
        || filters.path.as_deref().is_some_and(|path| path.len() > 512)
        || filters
            .client
            .as_deref()
            .is_some_and(|value| value.len() > 128)
        || filters
            .provider
            .as_deref()
            .is_some_and(|value| value.len() > 128)
        || filters
            .visitor
            .as_deref()
            .is_some_and(|value| value.len() > 128)
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "活动链路筛选条件无效"));
    }
    let offset = (page as usize - 1).saturating_mul(page_size as usize);
    let filter = ActiveLinkFilter {
        path: filters.path.as_deref(),
        client: filters.client.as_deref(),
        provider: filters.provider.as_deref(),
        visitor: filters.visitor.as_deref(),
        kind: filters.kind,
        keyword: &filters.keyword,
        include_public: grants.contains("page.public"),
        include_mappings: true,
    };
    let found = state
        .active_links
        .page(&account.username, filter, offset, page_size as usize);
    Ok(Json(json!({
        "items": found.items, "total": found.total,
        "page": page, "page_size": page_size, "sampled_at": now_ms(),
    })))
}

async fn detail(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let grants = role_permissions::effective(&permissions, &account).await;
    let link = state
        .active_links
        .get(&account.username, id)
        .ok_or_else(missing)?;
    if link.public_route && !grants.contains("page.public") {
        return Err(missing());
    }
    Ok(Json(json!(link)))
}

async fn set_bandwidth(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(limits): Json<DeviceBandwidthLimits>,
) -> Api {
    write_guard(&headers)?;
    validate_rates([limits.ingress, limits.egress])?;
    let _guard = state.mapping_gate.read().await;
    let (owner, link) = editable_link(&state, &permissions, &headers, id).await?;
    match state.active_links.set_bandwidth(&owner, id, limits) {
        ActiveLinkUpdate::Updated(current) => {
            state.history.operation(
                &owner,
                &link.path,
                "active_link_bandwidth_changed",
                "success",
            );
            Ok(Json(json!(current)))
        }
        ActiveLinkUpdate::Missing => Err(missing()),
        ActiveLinkUpdate::Closing => Err(ApiError(StatusCode::CONFLICT, "链路正在断开")),
        ActiveLinkUpdate::Unsupported => {
            Err(ApiError(StatusCode::CONFLICT, "此链路暂不支持单独限速"))
        }
    }
}

async fn disconnect(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Api {
    write_guard(&headers)?;
    let _guard = state.mapping_gate.read().await;
    let (owner, link) = editable_link(&state, &permissions, &headers, id).await?;
    if !state.active_links.disconnect(&owner, id) {
        return Err(missing());
    }
    state
        .history
        .operation(&owner, &link.path, "active_link_disconnected", "success");
    Ok(Json(json!({"closed": true})))
}

/// 根据链路所属业务类型核对细粒度权限并保持跨账号隔离。
async fn editable_link(
    state: &State,
    permissions: &RolePermissions,
    headers: &HeaderMap,
    id: Uuid,
) -> Result<(String, ActiveLinkSnapshot), ApiError> {
    let account = auth(state, headers, Permission::Configure).await?;
    let grants = role_permissions::effective(permissions, &account).await;
    let link = state
        .active_links
        .get(&account.username, id)
        .ok_or_else(missing)?;
    if link.public_route && !grants.contains("page.public") {
        return Err(missing());
    }
    let required = if link.public_route {
        "public.manage"
    } else {
        "mappings.edit"
    };
    if !grants.contains(required) {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "当前账号未获此链路操作授权",
        ));
    }
    Ok((account.username, link))
}

fn missing() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "活动链路不存在或已结束")
}

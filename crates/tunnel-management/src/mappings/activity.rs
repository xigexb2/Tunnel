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
    response::{
        Sse,
        sse::{Event, KeepAlive},
    },
    routing::{get, put},
};
use serde::Deserialize;
use serde_json::json;
use std::{convert::Infallible, sync::Arc, time::Duration};
use tunnel_authorization::Permission;
use tunnel_protocol::bandwidth::DeviceBandwidthLimits;
use tunnel_session::{
    ActiveLinkFilter, ActiveLinkKind, ActiveLinkSnapshot, ActiveLinkUpdate, EndpointRouteMode,
    State, history::now_ms,
};
use uuid::Uuid;

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/active-links", get(list))
        .route("/api/v1/active-links/events", get(events))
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
    endpoint_id: Option<String>,
    route_mode: Option<String>,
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
    Ok(Json(page_json(
        &state,
        &account.username,
        &filters,
        grants.contains("page.public"),
    )?))
}

fn page_json(
    state: &State,
    owner: &str,
    filters: &Filters,
    include_public: bool,
) -> Result<serde_json::Value, ApiError> {
    let page = filters.page.unwrap_or(1);
    let page_size = crate::list_page_size(filters.page_size);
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
        || filters.endpoint_id.as_deref().is_some_and(|value| {
            value.is_empty() || value.len() > 36 || Uuid::parse_str(value).is_err()
        })
        || filters
            .route_mode
            .as_deref()
            .is_some_and(|value| !matches!(value, "endpoint_direct" | "server_relay"))
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "活动链路筛选条件无效"));
    }
    let offset = (page as usize - 1).saturating_mul(page_size as usize);
    let found = state.active_links.page(
        owner,
        ActiveLinkFilter {
            path: filters.path.as_deref(),
            endpoint_id: filters.endpoint_id.as_deref(),
            route_mode: filters.route_mode.as_deref().and_then(|value| match value {
                "endpoint_direct" => Some(EndpointRouteMode::EndpointDirect),
                "server_relay" => Some(EndpointRouteMode::ServerRelay),
                _ => None,
            }),
            client: filters.client.as_deref(),
            provider: filters.provider.as_deref(),
            visitor: filters.visitor.as_deref(),
            kind: filters.kind,
            keyword: &filters.keyword,
            include_public,
            include_mappings: true,
        },
        offset,
        page_size as usize,
    );
    Ok(
        json!({"items": found.items, "total": found.total, "page": page,
        "page_size": page_size, "sampled_at": now_ms()}),
    )
}

async fn events(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Query(filters): Query<Filters>,
) -> Result<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let account = auth(&state, &headers, Permission::Read).await?;
    let include_public = role_permissions::effective(&permissions, &account)
        .await
        .contains("page.public");
    // 首次构造时校验筛选条件，避免建立无法产出数据的长连接。
    page_json(&state, &account.username, &filters, include_public)?;
    let owner = account.username;
    let stream = futures_util::stream::unfold(
        (state, owner, filters, include_public),
        |(state, owner, filters, include_public)| async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let data = match page_json(&state, &owner, &filters, include_public) {
                Ok(value) => serde_json::to_string(&value).ok()?,
                Err(_) => return None,
            };
            Some((
                Ok(Event::default().event("active_links").data(data)),
                (state, owner, filters, include_public),
            ))
        },
    );
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(12))))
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

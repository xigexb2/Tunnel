//! 管理台读取及下载经设备身份认证的运行日志。

use crate::{Api, ApiError, accounts::auth, failure};
use axum::{
    Json,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::device_logs::RETAINED_ROWS;
use uuid::Uuid;

#[derive(Deserialize)]
pub(super) struct LogQuery {
    after: Option<i64>,
    before: Option<i64>,
    limit: Option<i64>,
    page: Option<i64>,
    page_size: Option<i64>,
    keyword: Option<String>,
    level: Option<String>,
}

pub(super) async fn page(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(device): Path<Uuid>,
    Query(query): Query<LogQuery>,
) -> Api {
    let device = device.to_string();
    authorize(&state, &headers, &device).await?;
    if query.after.is_none() && query.before.is_none() && query.limit.is_none() {
        return history(&state, &device, query).await;
    }
    let limit = query.limit.unwrap_or(100);
    if !(1..=200).contains(&limit)
        || query.after.is_some_and(|cursor| cursor < 0)
        || query.before.is_some_and(|cursor| cursor < 1)
        || query.after.zip(query.before).is_some()
        || query.page.is_some()
        || query.page_size.is_some()
        || query.keyword.is_some()
        || query.level.is_some()
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "设备日志查询参数无效"));
    }
    let page = state
        .db
        .device_logs_page(&device, query.after, query.before, limit)
        .await
        .map_err(failure)?;
    Ok(Json(json!(page)))
}

async fn history(state: &State, device: &str, query: LogQuery) -> Api {
    let page = query.page.unwrap_or(1);
    let size = crate::list_page_size(query.page_size);
    let keyword = query.keyword.as_deref().unwrap_or_default().trim();
    let level = query.level.as_deref().unwrap_or_default();
    if !(1..=RETAINED_ROWS).contains(&page)
        || !(1..=100).contains(&size)
        || keyword.len() > 384
        || !matches!(level, "" | "info" | "warn" | "error")
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "客户端日志筛选参数无效"));
    }
    let history = state
        .db
        .device_log_history(device, keyword, level, page, size)
        .await
        .map_err(failure)?;
    Ok(Json(json!(history)))
}

pub(super) async fn download(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(device): Path<Uuid>,
) -> Result<Response, ApiError> {
    let device = device.to_string();
    authorize(&state, &headers, &device).await?;
    let page = state
        .db
        .device_logs_page(&device, Some(0), None, RETAINED_ROWS)
        .await
        .map_err(failure)?;
    let mut payload = Vec::new();
    for record in page.items {
        serde_json::to_writer(&mut payload, &record).map_err(failure)?;
        payload.push(b'\n');
    }
    let filename =
        HeaderValue::from_str(&format!("attachment; filename=\"device-{device}.jsonl\""))
            .map_err(failure)?;
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-ndjson"),
            ),
            (header::CONTENT_DISPOSITION, filename),
        ],
        payload,
    )
        .into_response())
}

pub(crate) async fn authorize(
    state: &State,
    headers: &HeaderMap,
    device: &str,
) -> Result<String, ApiError> {
    let account = auth(state, headers, Permission::Read).await?;
    let owner = state.db.device_owner(device).await.map_err(failure)?;
    if owner.is_some_and(|owner| account.role == "admin" || owner == account.username) {
        return Ok(account.username);
    }
    Err(ApiError(StatusCode::NOT_FOUND, "设备不存在"))
}

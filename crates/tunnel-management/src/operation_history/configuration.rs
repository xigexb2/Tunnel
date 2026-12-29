//! 管理会话只读取其授权范围内的配置生命周期。

use crate::{Api, ApiError, accounts::auth, failure};
use axum::{
    Json,
    extract::{Query, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::configuration_history::{HistoryFilter, Phase, ResourceKind};
use uuid::Uuid;

#[derive(Deserialize)]
pub(super) struct ConfigurationQuery {
    kind: Option<ResourceKind>,
    resource: Option<String>,
    device: Option<String>,
    operation_id: Option<Uuid>,
    keyword: Option<String>,
    keyword_codes: Option<String>,
    phase: Option<Phase>,
    page: Option<i64>,
    page_size: Option<i64>,
}

pub(super) async fn history(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Query(query): Query<ConfigurationQuery>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let page = query.page.unwrap_or(1);
    let page_size = crate::list_page_size(query.page_size);
    let keyword = query
        .keyword
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if !(1..=10_000).contains(&page)
        || !(1..=100).contains(&page_size)
        || query
            .resource
            .as_ref()
            .is_some_and(|value| value.len() > 128)
        || query.device.as_ref().is_some_and(|value| value.len() > 36)
        || keyword.is_some_and(|value| value.len() > 384)
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "配置历史查询参数无效"));
    }
    let operation_id = query.operation_id.map(|id| id.to_string());
    let codes = super::api::keyword_codes(query.keyword_codes.as_deref())?;
    let filter = HistoryFilter {
        owner: (account.role != "admin").then_some(account.username.as_str()),
        kind: query.kind,
        resource: query.resource.as_deref(),
        device: query.device.as_deref(),
        operation_id: operation_id.as_deref(),
        keyword,
        keyword_codes: &codes,
        phase: query.phase,
    };
    let history = state
        .db
        .configuration_history(filter, page, page_size)
        .await
        .map_err(failure)?;
    Ok(Json(json!(history)))
}

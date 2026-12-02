//! 运维告警历史仅允许使用管理会话读取所属账号的记录。

use super::*;
use crate::{accounts, projects};
use axum::http::header;
use tunnel_storage::notifications::AlertHistoryFilter;

#[derive(Deserialize)]
pub(super) struct EventQuery {
    since: Option<i64>,
    severity: Option<String>,
    status: Option<String>,
    rule_id: Option<String>,
    keyword: Option<String>,
    page: Option<i64>,
    page_size: Option<i64>,
}

pub(super) async fn list(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Query(query): Query<EventQuery>,
) -> Api {
    if headers.contains_key(header::AUTHORIZATION) || projects::requested(&headers)?.is_some() {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "请在个人工作区查看运维告警",
        ));
    }
    let account = accounts::check_permission(
        accounts::session_account(&state, &headers).await?,
        Permission::Read,
    )?;
    if let Some(rule_id) = &query.rule_id {
        validate_id(rule_id)?;
    }
    let severity = query.severity.as_deref().unwrap_or("");
    let status = query.status.as_deref().unwrap_or("");
    if !matches!(severity, "" | "info" | "warning" | "critical")
        || !matches!(status, "" | "firing" | "resolved")
    {
        return Err(bad_request("告警级别或状态无效"));
    }
    let keyword = query.keyword.as_deref().unwrap_or("").trim();
    if keyword.chars().count() > 128 || keyword.chars().any(char::is_control) {
        return Err(bad_request("告警关键词无效"));
    }
    let now = tunnel_pki::now();
    let filter = AlertHistoryFilter {
        since: query
            .since
            .unwrap_or(now.saturating_sub(86_400))
            .max(now.saturating_sub(30 * 86_400)),
        severity,
        status,
        rule_id: query.rule_id.as_deref().unwrap_or(""),
        keyword,
        page: query.page.unwrap_or(1).clamp(1, 5_001),
        page_size: query.page_size.unwrap_or(10).clamp(1, 100),
    };
    let (total, events) = state
        .db
        .alert_history(&account.username, &filter)
        .await
        .map_err(store_error)?;
    Ok(Json(json!({
        "events": events,
        "total": total,
        "page": filter.page,
        "page_size": filter.page_size,
    })))
}

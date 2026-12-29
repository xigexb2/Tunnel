//! 管理当前服务进程的系统日志与采样策略。

use crate::{Api, ApiError, accounts::session_account, write_guard};
use axum::{
    Json, Router,
    extract::{Query, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, put},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_logging::runtime::{Filter, Level, Settings, global};
use tunnel_session::State;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/system-logs", get(list).delete(clear))
        .route("/api/v1/system-logs/settings", put(configure))
}

#[derive(Deserialize)]
struct LogQuery {
    from: Option<i64>,
    to: Option<i64>,
    level: Option<Level>,
    component: Option<String>,
    keyword: Option<String>,
    page: Option<usize>,
    page_size: Option<usize>,
}

impl LogQuery {
    fn filter(self) -> Result<Filter, ApiError> {
        let filter = Filter {
            from: self.from,
            to: self.to,
            level: self.level,
            component: self.component,
            keyword: self.keyword,
        };
        if !filter.is_valid() {
            return Err(ApiError(StatusCode::BAD_REQUEST, "系统日志筛选条件无效"));
        }
        Ok(filter)
    }
}

async fn list(Query(query): Query<LogQuery>) -> Api {
    let page = query.page.unwrap_or(1);
    let page_size = crate::list_page_size(query.page_size);
    if !(1..=5_000).contains(&page) || !(1..=100).contains(&page_size) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "系统日志分页参数无效"));
    }
    Ok(Json(json!(global().page(
        &query.filter()?,
        page,
        page_size
    ))))
}

async fn configure(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<Settings>,
) -> Api {
    write_guard(&headers)?;
    let actor = session_account(&state, &headers).await?;
    if !global().configure(input) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            input
                .validation_error()
                .unwrap_or("系统日志设置超出允许范围"),
        ));
    }
    state.history.operation(
        &actor.username,
        "system-logs",
        "update_system_log_settings",
        "success",
    );
    Ok(Json(json!(input)))
}

async fn clear(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Query(query): Query<LogQuery>,
) -> Api {
    write_guard(&headers)?;
    let actor = session_account(&state, &headers).await?;
    let filter = query.filter()?;
    if !filter.is_filtered() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "请指定需要清理的系统日志范围",
        ));
    }
    let deleted = global().clear(&filter);
    state.history.operation(
        &actor.username,
        "system-logs",
        "clear_system_logs",
        "success",
    );
    Ok(Json(json!({"deleted": deleted})))
}

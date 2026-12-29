//! 通知管理 API 只返回脱敏配置与持久化状态

mod alert_history;
mod channels;
mod preview;
mod rules;
mod templates;

use crate::{Api, ApiError, auth, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::notifications::{
    DeliveryHistoryFilter, NotificationCipher, NotificationStoreError,
};

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/v1/notification-channels",
            get(channels::list).post(channels::create),
        )
        .route(
            "/api/v1/notification-channels/{id}",
            get(channels::get_one)
                .put(channels::update)
                .delete(channels::delete),
        )
        .route(
            "/api/v1/notification-channels/{id}/test",
            post(channels::test),
        )
        .route("/api/v1/notification-templates", get(templates::kinds))
        .route(
            "/api/v1/notification-templates/{kind}",
            get(templates::defaults),
        )
        .route(
            "/api/v1/notification-templates/{kind}/{event_type}/{phase}/preview",
            post(templates::preview_default),
        )
        .route(
            "/api/v1/notification-channels/{id}/templates",
            get(templates::list),
        )
        .route(
            "/api/v1/notification-channels/{id}/templates/{event_type}/{phase}",
            axum::routing::put(templates::save).delete(templates::reset),
        )
        .route(
            "/api/v1/notification-channels/{id}/templates/{event_type}/{phase}/preview",
            post(templates::preview),
        )
        .route("/api/v1/alert-rules", get(rules::list).post(rules::create))
        .route("/api/v1/alert-rules/preview", post(preview::render))
        .route(
            "/api/v1/alert-rules/{id}",
            get(rules::get_one).put(rules::update).delete(rules::delete),
        )
        .route("/api/v1/alerts", get(alerts))
        .route("/api/v1/operations/alert-events", get(alert_history::list))
        .route("/api/v1/notification-deliveries", get(deliveries))
        .route("/api/v1/notification-deliveries/{id}/retry", post(retry))
        .layer(DefaultBodyLimit::max(16 * 1024))
}

type CipherExtension = Option<Extension<Option<Arc<NotificationCipher>>>>;

fn cipher(extension: CipherExtension) -> Result<Arc<NotificationCipher>, ApiError> {
    extension.and_then(|Extension(value)| value).ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "服务端未配置通知加密密钥",
    ))
}

#[derive(Deserialize)]
pub(super) struct Revision {
    revision: i64,
}

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<i64>,
}

#[derive(Deserialize)]
struct DeliveryQuery {
    limit: Option<i64>,
    channel_id: Option<String>,
    event_type: Option<String>,
    status: Option<String>,
    keyword: Option<String>,
    keyword_codes: Option<String>,
    page: Option<i64>,
    page_size: Option<i64>,
}

async fn alerts(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let rows = state
        .db
        .alert_instances(&account.username, query.limit.unwrap_or(100))
        .await
        .map_err(store_error)?;
    Ok(Json(json!({ "alerts": rows })))
}

async fn deliveries(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Query(query): Query<DeliveryQuery>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    if let Some(id) = &query.channel_id {
        validate_id(id)?;
    }
    let page = query.page.unwrap_or(1);
    let page_size = crate::list_page_size(
        query
            .page_size
            .or_else(|| query.limit.map(|limit| limit.clamp(1, 500))),
    );
    let keyword = query
        .keyword
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if !(1..=i32::MAX as i64).contains(&page)
        || query
            .page_size
            .is_some_and(|size| !(1..=100).contains(&size))
        || keyword.is_some_and(|value| value.len() > 384)
        || query
            .event_type
            .as_ref()
            .is_some_and(|value| value.len() > 64)
        || query.status.as_ref().is_some_and(|value| value.len() > 32)
    {
        return Err(bad_request("投递记录查询参数无效"));
    }
    let codes = crate::operation_history::keyword_codes(query.keyword_codes.as_deref())?;
    let filter = DeliveryHistoryFilter {
        channel_id: query.channel_id.as_deref(),
        event_type: query.event_type.as_deref(),
        status: query.status.as_deref(),
        keyword,
        keyword_codes: &codes,
        page,
        page_size,
    };
    let ((total, rows), backlog) = tokio::try_join!(
        state
            .db
            .notification_delivery_history(&account.username, filter),
        state.db.notification_backlog(&account.username),
    )
    .map_err(store_error)?;
    Ok(Json(
        json!({ "deliveries": rows, "backlog": backlog, "total": total, "page": page, "page_size": page_size }),
    ))
}

async fn retry(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    cipher_extension: CipherExtension,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    validate_id(&id)?;
    cipher(cipher_extension)?;
    let delivery = state
        .db
        .retry_notification(&account.username, &id, tunnel_pki::now())
        .await
        .map_err(store_error)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "operation_id": delivery })),
    ))
}

fn validate_id(id: &str) -> Result<(), ApiError> {
    uuid::Uuid::parse_str(id)
        .map(|_| ())
        .map_err(|_| bad_request("资源标识无效"))
}

fn bad_request(message: &'static str) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, message)
}

fn store_error(error: anyhow::Error) -> ApiError {
    match error.downcast_ref::<NotificationStoreError>() {
        Some(NotificationStoreError::NotFound) => ApiError(StatusCode::NOT_FOUND, "通知资源不存在"),
        Some(NotificationStoreError::Conflict) => {
            ApiError(StatusCode::CONFLICT, "通知资源已改变或仍被引用")
        }
        Some(NotificationStoreError::Capacity) => {
            ApiError(StatusCode::SERVICE_UNAVAILABLE, "通知存储容量已满")
        }
        Some(NotificationStoreError::RateLimited) => {
            ApiError(StatusCode::TOO_MANY_REQUESTS, "通知操作过于频繁")
        }
        Some(NotificationStoreError::Invalid) => bad_request("通知配置无效"),
        None => ApiError(StatusCode::INTERNAL_SERVER_ERROR, "通知存储操作失败"),
    }
}

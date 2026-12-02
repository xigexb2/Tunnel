//! 使用设备日志持久游标续接历史跟随，保留窗口外的缺口随分页返回。

use super::{LAST_EVENT_ID, Limits, SAMPLE_TIMEOUT, STREAM_LIFETIME, Subscription};
use crate::{ApiError, ClientIp, LoginIpBans, failure, operation_history::device_logs::authorize};
use axum::{
    Extension,
    extract::{Path, State as AppState},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{
        IntoResponse, Response, Sse,
        sse::{Event, KeepAlive},
    },
};
use serde_json::{Value, json};
use std::{
    convert::Infallible,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::time::{Interval, MissedTickBehavior, interval, timeout};
use tunnel_session::State;
use tunnel_storage::device_logs::DeviceLogsPage;
use uuid::Uuid;

struct LogStream {
    permissions: crate::RolePermissions,
    subscription: Subscription,
    state: Arc<State>,
    headers: HeaderMap,
    client_ip: IpAddr,
    bans: LoginIpBans,
    device: String,
    after: Option<i64>,
    interval: Interval,
    deadline: Instant,
    ended: bool,
}

impl LogStream {
    async fn page(&self) -> Result<DeviceLogsPage, ApiError> {
        crate::role_permissions::authorize(
            &self.permissions,
            &self.state,
            &self.headers,
            "/api/v1/clients/{client}/logs/events",
            &axum::http::Method::GET,
        )
        .await?;
        let owner = authorize(&self.state, &self.headers, &self.device).await?;
        if owner != self.subscription.scope.owner {
            return Err(ApiError(StatusCode::FORBIDDEN, "管理空间授权已变更"));
        }
        let result = self
            .state
            .db
            .device_logs_page(&self.device, self.after, None, 100)
            .await
            .map_err(failure)?;
        if self
            .after
            .is_some_and(|cursor| cursor > result.latest_cursor)
        {
            return self
                .state
                .db
                .device_logs_page(&self.device, None, None, 100)
                .await
                .map_err(failure);
        }
        Ok(result)
    }

    async fn next(&mut self) -> Option<Event> {
        while !self.ended {
            self.interval.tick().await;
            if Instant::now() >= self.deadline || self.bans.locked_until(self.client_ip).is_some() {
                return None;
            }
            let page = timeout(SAMPLE_TIMEOUT, self.page()).await;
            if self.bans.locked_until(self.client_ip).is_some() {
                return None;
            }
            let page = match page {
                Ok(Ok(page)) => page,
                Ok(Err(ApiError(code, _)))
                    if matches!(
                        code,
                        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
                    ) =>
                {
                    self.ended = true;
                    return Some(
                        Event::default()
                            .event("access_changed")
                            .data(code.as_u16().to_string()),
                    );
                }
                Ok(Err(_)) | Err(_) => return None,
            };
            let kind = match self.after {
                None => "log_snapshot",
                Some(cursor) if cursor > page.latest_cursor => "log_reset",
                Some(cursor) if cursor == page.latest_cursor => continue,
                Some(_) => "logs",
            };
            let cursor = if kind == "logs" {
                page.items
                    .last()
                    .map_or(page.latest_cursor, |item| item.cursor)
            } else {
                page.latest_cursor
            };
            let data = stream_page(page);
            self.after = Some(cursor);
            return Event::default()
                .event(kind)
                .id(cursor.to_string())
                .json_data(data)
                .ok();
        }
        None
    }
}

fn stream_page(page: DeviceLogsPage) -> Value {
    let rows: Vec<_> = page.items.into_iter().map(|log| json!({
        "cursor": log.cursor.to_string(), "happened_at": log.happened_at,
        "occurred_at": log.occurred_at, "event": log.event, "level": log.level, "dropped": log.dropped
    })).collect();
    json!({
        "items": rows, "oldest_cursor": page.oldest_cursor.to_string(),
        "latest_cursor": page.latest_cursor.to_string(), "has_more": page.has_more,
        "retained_dropped":page.retained_dropped, "pruned_since_after":page.pruned_since_after
    })
}

pub(super) async fn events(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<crate::RolePermissions>,
    Extension(limits): Extension<Arc<Limits>>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    Extension(bans): Extension<LoginIpBans>,
    Path(device): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let device = device.to_string();
    let owner = authorize(&state, &headers, &device).await?;
    let after = headers
        .get(LAST_EVENT_ID)
        .map(|value| {
            value
                .to_str()
                .ok()
                .and_then(|cursor| cursor.parse::<i64>().ok())
                .filter(|cursor| *cursor >= 0)
                .ok_or(ApiError(StatusCode::BAD_REQUEST, "设备日志游标无效"))
        })
        .transpose()?;
    let subscription = limits.subscribe(owner)?;
    let mut cadence = interval(Duration::from_secs(2));
    cadence.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let stream = LogStream {
        permissions,
        subscription,
        state,
        headers,
        client_ip,
        bans,
        device,
        after,
        interval: cadence,
        deadline: Instant::now() + STREAM_LIFETIME,
        ended: false,
    };
    let events = futures_util::stream::unfold(stream, |mut stream| async move {
        let event = stream.next().await?;
        Some((Ok::<_, Infallible>(event), stream))
    });
    let mut response = Sse::new(events)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(12)))
        .into_response();
    response
        .headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    Ok(response)
}

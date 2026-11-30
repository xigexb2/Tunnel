//! 解析流量报表筛选条件并确定管理会话的查询范围

mod csv;

pub(super) use csv::export_report;

use crate::{Api, ApiError, accounts::auth, failure, operation_history::REPORT_ZONE};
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
use tunnel_storage::history::{ReportFilter, ReportPosition, ReportRow};
use uuid::Uuid;

const REPORT_LIMIT: u32 = 5_000;
const MAX_PAGE_SIZE: u32 = 200;

#[derive(Deserialize)]
pub(super) struct ReportQuery {
    period: String,
    dimension: Option<String>,
    source: Option<String>,
    owner: Option<String>,
    device: Option<Uuid>,
    from: i64,
    until: i64,
    limit: Option<u32>,
    cursor: Option<String>,
}

impl ReportQuery {
    fn is_direct(&self) -> Result<bool, ApiError> {
        match self.source.as_deref() {
            Some("direct") => Ok(true),
            Some("relay") | None => Ok(false),
            _ => Err(ApiError(StatusCode::BAD_REQUEST, "无效的流量来源")),
        }
    }

    fn page_size(&self) -> Result<Option<u32>, ApiError> {
        match self.limit {
            Some(size @ 1..=MAX_PAGE_SIZE) => Ok(Some(size)),
            None if self.cursor.is_none() => Ok(None),
            _ => Err(ApiError(
                StatusCode::BAD_REQUEST,
                "分页条数必须在 1 至 200 之间",
            )),
        }
    }

    fn position(
        &self,
        by_device: bool,
        scope: Option<&str>,
    ) -> Result<Option<ReportPosition<'_>>, ApiError> {
        let Some(cursor) = &self.cursor else {
            return Ok(None);
        };
        let invalid = || ApiError(StatusCode::BAD_REQUEST, "流量报表游标无效");
        if cursor.len() > 100 {
            return Err(invalid());
        }
        let (bucket, suffix) = cursor.split_once('.').ok_or_else(invalid)?;
        let (owner, device) = suffix.rsplit_once('.').ok_or_else(invalid)?;
        let bucket = bucket.parse::<i64>().map_err(|_| invalid())?;
        if bucket < self.from
            || bucket >= self.until
            || owner.is_empty()
            || owner.chars().count() > 40
            || scope.is_some_and(|scope| scope != owner)
        {
            return Err(invalid());
        }
        if by_device {
            let id = Uuid::parse_str(device).map_err(|_| invalid())?;
            if id.to_string() != device || self.device.is_some_and(|filter| filter != id) {
                return Err(invalid());
            }
        } else if !device.is_empty() {
            return Err(invalid());
        }
        Ok(Some(ReportPosition {
            bucket,
            owner,
            device,
        }))
    }
}

struct ReportSelection {
    period: String,
    owner: Option<String>,
    device: Option<String>,
    by_device: bool,
    direct: bool,
    from: i64,
    until: i64,
}

impl ReportSelection {
    async fn rows(
        &self,
        state: &State,
        after: Option<ReportPosition<'_>>,
        limit: u32,
    ) -> anyhow::Result<Vec<ReportRow>> {
        state
            .db
            .flow_report(ReportFilter {
                period: &self.period,
                scope: self.owner.as_deref(),
                device: self.device.as_deref(),
                by_device: self.by_device,
                direct: self.direct,
                from: self.from,
                until: self.until,
                after,
                limit,
            })
            .await
    }
}

async fn report_selection(
    state: &State,
    headers: &HeaderMap,
    query: &ReportQuery,
) -> Result<ReportSelection, ApiError> {
    let account = auth(state, headers, Permission::Read).await?;
    let by_device = match query.dimension.as_deref() {
        Some("device") => true,
        Some("account") | None => false,
        _ => return Err(ApiError(StatusCode::BAD_REQUEST, "无效的统计维度")),
    };
    if !matches!(query.period.as_str(), "minute" | "hour" | "day" | "month")
        || query.from < 0
        || query.from >= query.until
        || (!by_device && query.device.is_some())
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "检查时间范围、周期和统计维度",
        ));
    }
    let scope = if account.role == "admin" {
        query.owner.as_deref()
    } else {
        if query
            .owner
            .as_ref()
            .is_some_and(|name| name != &account.username)
        {
            return Err(ApiError(StatusCode::FORBIDDEN, "仅可查询本人历史"));
        }
        Some(account.username.as_str())
    };
    let device = query.device.map(|id| id.to_string());
    if let (Some(device), Some(owner)) = (device.as_deref(), scope) {
        let owner_of_device = state.db.device_owner(device).await.map_err(failure)?;
        if owner_of_device.as_deref() != Some(owner) {
            return Err(ApiError(StatusCode::NOT_FOUND, "设备不存在"));
        }
    }
    Ok(ReportSelection {
        period: query.period.clone(),
        owner: scope.map(str::to_owned),
        device,
        by_device,
        direct: query.is_direct()?,
        from: query.from,
        until: query.until,
    })
}

pub(super) async fn report(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Query(query): Query<ReportQuery>,
) -> Api {
    let page_size = query.page_size()?;
    let size = page_size.unwrap_or(REPORT_LIMIT);
    let selection = report_selection(&state, &headers, &query).await?;
    let after = query.position(selection.by_device, selection.owner.as_deref())?;
    let direct = selection.direct;
    let mut rows = selection
        .rows(&state, after, size + 1)
        .await
        .map_err(failure)?;
    let overflow = rows.len() > size as usize;
    rows.truncate(size as usize);
    let has_more = overflow && page_size.is_some();
    let next_cursor = rows
        .last()
        .filter(|_| has_more)
        .map(|row| format!("{}.{}.{}", row.bucket, row.owner, row.device));
    let rows: Vec<_> = rows.into_iter().map(|row| {
        let recorded = row.has_recorded_bytes(direct);
        json!({
            "owner":row.owner, "device":row.device, "bucket":row.bucket,
            "bytes_up":recorded.then(|| row.bytes_up.to_string()),
            "bytes_down":recorded.then(|| row.bytes_down.to_string()),
            "datagrams_up":row.datagrams_up.to_string(), "datagrams_down":row.datagrams_down.to_string(),
            "unsettled":direct.then(|| row.unsettled.to_string()),
        })
    }).collect();
    let source = if direct { "direct" } else { "relay" };
    Ok(Json(json!({
        "timezone": REPORT_ZONE,
        "source": source,
        "truncated": overflow && page_size.is_none(),
        "has_more": has_more,
        "next_cursor": next_cursor,
        "rows": rows
    })))
}

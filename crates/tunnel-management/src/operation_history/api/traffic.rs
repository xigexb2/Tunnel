//! 提供流量分页查询和有界 CSV 导出

use crate::{Api, ApiError, accounts::auth, failure, operation_history::REPORT_ZONE};
use axum::{
    Json,
    extract::{Query, State as AppState},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use std::{fmt::Write, sync::Arc};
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

async fn report_rows(
    state: &State,
    headers: &HeaderMap,
    query: &ReportQuery,
    limit: u32,
) -> Result<Vec<ReportRow>, ApiError> {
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
    let after = query.position(by_device, scope)?;
    let device = query.device.map(|id| id.to_string());
    if let (Some(device), Some(owner)) = (device.as_deref(), scope) {
        let owner_of_device = state.db.device_owner(device).await.map_err(failure)?;
        if owner_of_device.as_deref() != Some(owner) {
            return Err(ApiError(StatusCode::NOT_FOUND, "设备不存在"));
        }
    }
    state
        .db
        .flow_report(ReportFilter {
            period: &query.period,
            scope,
            device: device.as_deref(),
            by_device,
            direct: query.is_direct()?,
            from: query.from,
            until: query.until,
            after,
            limit,
        })
        .await
        .map_err(failure)
}

pub(super) async fn report(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Query(query): Query<ReportQuery>,
) -> Api {
    let direct = query.is_direct()?;
    let page_size = query.page_size()?;
    let size = page_size.unwrap_or(REPORT_LIMIT);
    let mut rows = report_rows(&state, &headers, &query, size + 1).await?;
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

fn csv_identifier(value: &str) -> String {
    // 保留文本身份，防止表格软件将以运算符开头的账号解释为公式。
    let prefix = if value.starts_with(['=', '+', '-', '@', '\t', '\r', '\n']) {
        "'"
    } else {
        ""
    };
    format!("\"{prefix}{}\"", value.replace('"', "\"\""))
}

pub(super) async fn export_report(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Query(query): Query<ReportQuery>,
) -> Result<Response, ApiError> {
    let direct = query.is_direct()?;
    if query.limit.is_some() || query.cursor.is_some() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "导出使用完整筛选范围，请移除分页参数",
        ));
    }
    let rows = report_rows(&state, &headers, &query, REPORT_LIMIT + 1).await?;
    if rows.len() > REPORT_LIMIT as usize {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "导出超过 5000 条记录，请缩小查询范围",
        ));
    }
    let mut csv = String::from(if direct {
        "\u{feff}时间桶起点(UTC毫秒),账号,提供端设备ID,客户端自报请求字节,客户端自报响应字节,该时间桶建立且未结算的直连数\r\n"
    } else {
        "\u{feff}时间桶起点(UTC毫秒),账号,设备ID,请求字节,响应字节,请求报文,响应报文\r\n"
    });
    for row in rows {
        write!(
            csv,
            "{},{},{}",
            row.bucket,
            csv_identifier(&row.owner),
            csv_identifier(&row.device),
        )
        .map_err(failure)?;
        if direct {
            if row.has_recorded_bytes(true) {
                write!(csv, ",{},{}", row.bytes_up, row.bytes_down).map_err(failure)?;
            } else {
                csv.push_str(",,");
            }
            write!(csv, ",{}\r\n", row.unsettled).map_err(failure)?;
        } else {
            write!(
                csv,
                ",{},{},{},{}\r\n",
                row.bytes_up, row.bytes_down, row.datagrams_up, row.datagrams_down
            )
            .map_err(failure)?;
        }
    }
    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=traffic-history.csv",
            ),
        ],
        csv,
    )
        .into_response())
}

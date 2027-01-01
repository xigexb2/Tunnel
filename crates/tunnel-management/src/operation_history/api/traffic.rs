//! 解析流量报表筛选条件并确定管理会话的查询范围

mod csv;
pub(super) mod exports;
mod observation;
mod totals;

pub(super) use csv::export_report;

use crate::{Api, ApiError, accounts::auth, failure, operation_history::REPORT_ZONE};
use axum::{
    Json,
    extract::{Query, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::history::{
    ReportDimension, ReportFilter, ReportOrder, ReportPosition, ReportRow,
};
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
    resource: Option<String>,
    keyword: Option<String>,
    #[serde(default)]
    order: ReportOrder,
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
        selection: &ReportSelection,
    ) -> Result<Option<ReportPosition<'_>>, ApiError> {
        let Some(cursor) = &self.cursor else {
            return Ok(None);
        };
        let invalid = || ApiError(StatusCode::BAD_REQUEST, "流量报表游标无效");
        if cursor.len() > 288 {
            return Err(invalid());
        }
        let (context, cursor) = cursor
            .strip_prefix("v2.")
            .and_then(|versioned| versioned.split_once('.'))
            .ok_or_else(invalid)?;
        if context != selection.cursor_context() {
            return Err(invalid());
        }
        let dimension = selection.dimension;
        let (bucket, owner, device) = if let Some(name) = dimension.attributed() {
            let (prefix, cursor) = cursor.split_once(':').ok_or_else(invalid)?;
            if prefix != name {
                return Err(invalid());
            }
            let (bucket, suffix) = cursor.split_once(':').ok_or_else(invalid)?;
            let (owner, device) = suffix.split_once(':').ok_or_else(invalid)?;
            (bucket, owner, device)
        } else {
            let (bucket, suffix) = cursor.split_once('.').ok_or_else(invalid)?;
            let (owner, device) = suffix.rsplit_once('.').ok_or_else(invalid)?;
            (bucket, owner, device)
        };
        let bucket = bucket.parse::<i64>().map_err(|_| invalid())?;
        if bucket < self.from
            || bucket >= self.until
            || (dimension != ReportDimension::Global && owner.is_empty())
            || owner.chars().count() > 40
            || (dimension != ReportDimension::Global
                && selection
                    .owner
                    .as_deref()
                    .is_some_and(|scope| scope != owner))
        {
            return Err(invalid());
        }
        if dimension == ReportDimension::Device {
            let id = Uuid::parse_str(device).map_err(|_| invalid())?;
            if id.to_string() != device || self.device.is_some_and(|filter| filter != id) {
                return Err(invalid());
            }
        } else if dimension.attributed().is_some() {
            if !valid_resource(dimension, device)
                || self
                    .resource
                    .as_deref()
                    .is_some_and(|filter| filter != device)
            {
                return Err(invalid());
            }
        } else if dimension != ReportDimension::Global && !device.is_empty() {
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
    dimension: ReportDimension,
    resource: Option<String>,
    keyword_pattern: Option<String>,
    direct: bool,
    observe_gateway: bool,
    order: ReportOrder,
    principal: String,
    from: i64,
    until: i64,
}

impl ReportSelection {
    fn cursor_context(&self) -> String {
        let scope = json!([
            &self.principal,
            &self.owner,
            &self.device,
            self.dimension.name(),
            &self.resource,
            self.direct,
            &self.period,
            self.order.name(),
            self.from,
            self.until
        ]);
        let mut context = Sha256::new();
        context.update(scope.to_string());
        if let Some(pattern) = &self.keyword_pattern {
            context.update(pattern);
        }
        data_encoding::HEXLOWER.encode(&context.finalize())
    }

    fn cursor(&self, row: &ReportRow) -> String {
        let context = self.cursor_context();
        match self.dimension.attributed() {
            Some(name) => format!(
                "v2.{context}.{name}:{}:{}:{}",
                row.bucket, row.owner, row.device
            ),
            None => format!("v2.{context}.{}.{}.{}", row.bucket, row.owner, row.device),
        }
    }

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
                dimension: self.dimension,
                resource: self.resource.as_deref(),
                keyword_pattern: self.keyword_pattern.as_deref(),
                direct: self.direct,
                from: self.from,
                until: self.until,
                order: self.order,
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
    let dimension = match query.dimension.as_deref() {
        Some("global") => ReportDimension::Global,
        Some("device") => ReportDimension::Device,
        Some("credential") => ReportDimension::Credential,
        Some("mapping") => ReportDimension::Mapping,
        Some("endpoint") => ReportDimension::Endpoint,
        Some("node") => ReportDimension::Node,
        Some("account") | None => ReportDimension::Account,
        _ => return Err(ApiError(StatusCode::BAD_REQUEST, "无效的统计维度")),
    };
    let direct = query.is_direct()?;
    let keyword = query.keyword.as_deref().unwrap_or_default().trim();
    if keyword.chars().count() > 128 || keyword.chars().any(char::is_control) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "无效的流量查询关键词"));
    }
    let keyword_pattern = (!keyword.is_empty()).then(|| {
        let escaped = keyword
            .to_lowercase()
            .replace('!', "!!")
            .replace('%', "!%")
            .replace('_', "!_");
        format!("%{escaped}%")
    });
    if !matches!(query.period.as_str(), "minute" | "hour" | "day" | "month")
        || query.from < 0
        || query.from >= query.until
        || (dimension != ReportDimension::Device && query.device.is_some())
        || (direct && (dimension.attributed().is_some() || dimension == ReportDimension::Global))
        || query
            .resource
            .as_deref()
            .is_some_and(|key| !valid_resource(dimension, key))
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
    // 历史行本身携带采样时的归属，设备记录删除后仍可按原账号查询。
    if let (Some(device), Some(owner)) = (device.as_deref(), scope)
        && state
            .db
            .device_owner(device)
            .await
            .map_err(failure)?
            .as_deref()
            != Some(owner)
        && !state
            .db
            .owns_flow_history(owner, device)
            .await
            .map_err(failure)?
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "设备不存在"));
    }
    Ok(ReportSelection {
        period: query.period.clone(),
        owner: scope.map(str::to_owned),
        device,
        dimension,
        resource: query.resource.clone(),
        keyword_pattern,
        direct,
        observe_gateway: !direct && account.role == "admin",
        order: query.order,
        principal: account.username,
        from: query.from,
        until: query.until,
    })
}

fn valid_resource(dimension: ReportDimension, key: &str) -> bool {
    let uuid = |value: &str| Uuid::parse_str(value).is_ok_and(|parsed| parsed.to_string() == value);
    match dimension {
        ReportDimension::Credential => key.split_once('/').is_some_and(|(device, generation)| {
            uuid(device)
                && generation
                    .parse::<i64>()
                    .is_ok_and(|parsed| parsed >= 0 && parsed.to_string() == generation)
        }),
        ReportDimension::Mapping => key
            .strip_prefix("/_xigexb/public/")
            .map_or_else(|| tunnel_protocol::validate_path(key).is_ok(), uuid),
        ReportDimension::Endpoint | ReportDimension::Node => {
            (1..=64).contains(&key.len())
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        }
        ReportDimension::Global | ReportDimension::Account | ReportDimension::Device => false,
    }
}

pub(super) async fn report(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Query(query): Query<ReportQuery>,
) -> Api {
    let page_size = query.page_size()?;
    let size = page_size.unwrap_or(REPORT_LIMIT);
    let selection = report_selection(&state, &headers, &query).await?;
    let after = query.position(&selection)?;
    let direct = selection.direct;
    let attribute = selection.dimension.attributed();
    let totals = totals::report(&state, &selection).await.map_err(failure)?;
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
        .map(|row| selection.cursor(row));
    let rows: Vec<_> = rows.into_iter().map(|row| {
        let recorded = row.has_recorded_bytes(direct);
        json!({
            "owner":row.owner,
            "device":if attribute.is_none() { &row.device } else { "" },
            "resource":attribute.map(|_| &row.device), "bucket":row.bucket,
            "bytes_up":recorded.then(|| row.bytes_up.to_string()),
            "bytes_down":recorded.then(|| row.bytes_down.to_string()),
            "datagrams_up":row.datagrams_up.to_string(), "datagrams_down":row.datagrams_down.to_string(),
            "unsettled":direct.then(|| row.unsettled.to_string()),
            "provider_matched":direct.then(|| row.provider_matched.to_string()),
            "provider_mismatched":direct.then(|| row.provider_mismatched.to_string()),
            "reporting": observation::Reporting::from_row(&row, direct),
        })
    }).collect();
    let source = if direct { "direct" } else { "relay" };
    Ok(Json(json!({
        "timezone": REPORT_ZONE,
        "source": source,
        "truncated": overflow && page_size.is_none(),
        "has_more": has_more,
        "next_cursor": next_cursor,
        "collection": selection.observe_gateway.then(|| observation::collection(&state.history)),
        "totals": {
            "bytes_up": totals.bytes_up.to_string(),
            "bytes_down": totals.bytes_down.to_string(),
            "datagrams_up": totals.datagrams_up.to_string(),
            "datagrams_down": totals.datagrams_down.to_string(),
            "unsettled": direct.then(|| totals.unsettled.to_string()),
        },
        "rows": rows
    })))
}

//! 通过管理会话读取历史记录并调度白名单任务。

use super::{DEFINITIONS, REPORT_ZONE, execute, next_times};
use crate::{Api, ApiError, accounts::auth, failure, write_guard};
use axum::{
    Json, Router,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::json;
use std::{fmt::Write, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_session::{State, history::now_ms};
use tunnel_storage::history::{OperationJob, ReportFilter, ReportRow};
use uuid::Uuid;

pub(crate) fn routes() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/history/traffic", get(report))
        .route("/api/v1/history/traffic.csv", get(export_report))
        .route("/api/v1/history/audit", get(audit))
        .route("/api/v1/jobs", get(jobs))
        .route("/api/v1/jobs/runs", get(job_runs))
        .route("/api/v1/jobs/preview", post(preview))
        .route("/api/v1/jobs/{id}", put(update))
        .route("/api/v1/jobs/{id}/run", post(run))
}

const REPORT_LIMIT: usize = 5_000;

#[derive(Deserialize)]
struct ReportQuery {
    period: String,
    dimension: Option<String>,
    source: Option<String>,
    owner: Option<String>,
    device: Option<Uuid>,
    from: i64,
    until: i64,
}

impl ReportQuery {
    fn is_direct(&self) -> Result<bool, ApiError> {
        match self.source.as_deref() {
            Some("direct") => Ok(true),
            Some("relay") | None => Ok(false),
            _ => Err(ApiError(StatusCode::BAD_REQUEST, "无效的流量来源")),
        }
    }
}

async fn report_rows(
    state: &State,
    headers: &HeaderMap,
    query: &ReportQuery,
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
        })
        .await
        .map_err(failure)
}

async fn report(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Query(query): Query<ReportQuery>,
) -> Api {
    let direct = query.is_direct()?;
    let rows = report_rows(&state, &headers, &query).await?;
    let truncated = rows.len() > REPORT_LIMIT;
    let rows: Vec<_> = rows.into_iter().take(REPORT_LIMIT).map(|row| {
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
    Ok(Json(
        json!({"timezone": REPORT_ZONE, "source":source, "truncated":truncated, "rows":rows}),
    ))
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

async fn export_report(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Query(query): Query<ReportQuery>,
) -> Result<Response, ApiError> {
    let direct = query.is_direct()?;
    let rows = report_rows(&state, &headers, &query).await?;
    if rows.len() > REPORT_LIMIT {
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

#[derive(Deserialize)]
struct AuditQuery {
    category: String,
    before: Option<i64>,
    cursor: Option<Uuid>,
}

async fn audit(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    if !matches!(
        query.category.as_str(),
        "login" | "connection" | "operation"
    ) || query.before.is_some() != query.cursor.is_some()
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "无效的审计类别或游标"));
    }
    let scope = (account.role != "admin").then_some(account.username.as_str());
    let cursor = query.cursor.map(|id| id.to_string());
    let before = query.before.zip(cursor.as_deref());
    let mut rows = state
        .db
        .audit(&query.category, scope, before, 51)
        .await
        .map_err(failure)?;
    let has_more = rows.len() > 50;
    rows.truncate(50);
    Ok(Json(json!({"rows":rows, "has_more":has_more})))
}

async fn jobs(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    auth(&state, &headers, Permission::Accounts).await?;
    Ok(Json(json!(state.db.jobs().await.map_err(failure)?)))
}

async fn job_runs(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    auth(&state, &headers, Permission::Accounts).await?;
    Ok(Json(json!(state.db.job_runs(100).await.map_err(failure)?)))
}

#[derive(Deserialize)]
struct Schedule {
    cron: String,
    timezone: String,
}

async fn preview(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<Schedule>,
) -> Api {
    write_guard(&headers)?;
    auth(&state, &headers, Permission::Accounts).await?;
    Ok(Json(json!({"times":preview_schedule(&input, 5)?})))
}

fn preview_schedule(schedule: &Schedule, count: usize) -> Result<Vec<i64>, ApiError> {
    next_times(&schedule.cron, &schedule.timezone, now_ms(), count).map_err(|error| {
        tracing::debug!(%error, "任务时间表达式无效");
        ApiError(StatusCode::BAD_REQUEST, "检查 Quartz 表达式与 IANA 时区")
    })
}

#[derive(Deserialize)]
struct JobUpdate {
    #[serde(flatten)]
    schedule: Schedule,
    enabled: bool,
    revision: i64,
}

fn job_id(id: &str) -> Result<(), ApiError> {
    if DEFINITIONS.iter().any(|(name, _)| *name == id) {
        Ok(())
    } else {
        Err(ApiError(StatusCode::NOT_FOUND, "任务不存在"))
    }
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<JobUpdate>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    job_id(&id)?;
    let next = preview_schedule(&input.schedule, 1)?.into_iter().next();
    if input.enabled && next.is_none() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "启用任务需要至少一个未来执行时间",
        ));
    }
    let job = OperationJob {
        id,
        cron: input.schedule.cron,
        timezone: input.schedule.timezone,
        enabled: i64::from(input.enabled),
        next_at: if input.enabled { next.unwrap_or(0) } else { 0 },
        revision: input.revision,
    };
    if !state.db.update_job(&job).await.map_err(failure)? {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "任务配置已更新，请刷新后重试",
        ));
    }
    state
        .history
        .operation(&account.username, &job.id, "update_job", "saved");
    Ok(Json(json!({"updated":true})))
}

async fn run(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Accounts).await?;
    job_id(&id)?;
    let guard = state
        .history
        .jobs
        .try_lock()
        .map_err(|_| ApiError(StatusCode::CONFLICT, "已有任务在执行"))?;
    let job = state
        .db
        .job(&id)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "任务不存在"))?;
    let result = execute(&state, &job, None).await.map_err(failure)?;
    drop(guard);
    let run = result.ok_or(ApiError(
        StatusCode::CONFLICT,
        "任务状态已变化，请刷新后重试",
    ))?;
    state.history.operation(
        &account.username,
        &id,
        "run_job",
        if run.status == "success" {
            "succeeded"
        } else {
            "failed"
        },
    );
    Ok(Json(json!(run)))
}

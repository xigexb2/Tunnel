//! 通过管理会话读取历史记录并调度白名单任务。

mod traffic;

use super::{DEFINITIONS, Journal, execute, next_times};
use crate::{Api, ApiError, accounts::auth, failure, write_guard};
use axum::{
    Json, Router,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::{State, history::now_ms};
use tunnel_storage::history::OperationJob;
use uuid::Uuid;

pub(crate) fn routes() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/history/traffic", get(traffic::report))
        .route("/api/v1/history/traffic.csv", get(traffic::export_report))
        .route(
            "/api/v1/history/traffic/exports",
            post(traffic::exports::create),
        )
        .route(
            "/api/v1/history/traffic/exports/{id}",
            get(traffic::exports::status).delete(traffic::exports::remove),
        )
        .route(
            "/api/v1/history/traffic/exports/{id}/download",
            get(traffic::exports::download),
        )
        .layer(axum::Extension(traffic::exports::Jobs::default()))
        .route("/api/v1/history/audit", get(audit))
        .route(
            "/api/v1/history/configuration",
            get(super::configuration::history),
        )
        .route(
            "/api/v1/devices/{device}/logs",
            get(super::device_logs::page),
        )
        .route(
            "/api/v1/devices/{device}/logs.jsonl",
            get(super::device_logs::download),
        )
        .route("/api/v1/jobs", get(jobs))
        .route("/api/v1/jobs/runs", get(job_runs))
        .route("/api/v1/jobs/preview", post(preview))
        .route("/api/v1/jobs/{id}", put(update))
        .route("/api/v1/jobs/{id}/run", post(run))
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
        "login" | "connection" | "operation" | "notification"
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
    auth(&state, &headers, Permission::Maintenance).await?;
    Ok(Json(json!(state.db.jobs().await.map_err(failure)?)))
}

async fn job_runs(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    auth(&state, &headers, Permission::Maintenance).await?;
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
    auth(&state, &headers, Permission::Maintenance).await?;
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
    let account = auth(&state, &headers, Permission::Maintenance).await?;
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
    journal: Option<axum::Extension<Arc<Journal>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Maintenance).await?;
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
    let result = execute(&state, &job, None, journal.as_ref().map(|entry| &entry.0))
        .await
        .map_err(failure)?;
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

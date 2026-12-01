//! 管理后台 CSV 导出与临时下载。

use super::{ReportQuery, csv, report_selection};
use crate::{
    ApiError,
    accounts::{auth, session},
    failure, write_guard,
};
use axum::{
    Extension, Json,
    body::{Body, Bytes},
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::{sync::Semaphore, task::AbortHandle, time::Instant};
use tunnel_authorization::Permission;
use tunnel_session::State;
use uuid::Uuid;

const MAX_JOBS: usize = 8;
const RETENTION: Duration = Duration::from_secs(600);
static WORKERS: Semaphore = Semaphore::const_new(2);

#[derive(Clone, Default)]
pub(in crate::operation_history::api) struct Jobs(Arc<Mutex<HashMap<Uuid, Job>>>);

struct Job {
    principal: String,
    owner: Option<String>,
    credential: [u8; 32],
    expiry: AbortHandle,
    outcome: Outcome,
}

enum Outcome {
    Pending(AbortHandle),
    Ready(Bytes),
    Failed(&'static str),
}

#[derive(Serialize)]
pub(in crate::operation_history::api) struct Receipt {
    id: Uuid,
    status: &'static str,
    error: Option<&'static str>,
}

impl Job {
    fn receipt(&self, id: Uuid) -> Receipt {
        let (status, error) = match self.outcome {
            Outcome::Pending(_) => ("pending", None),
            Outcome::Ready(_) => ("ready", None),
            Outcome::Failed(message) => ("failed", Some(message)),
        };
        Receipt { id, status, error }
    }

    fn abort(self) {
        self.expiry.abort();
        if let Outcome::Pending(handle) = self.outcome {
            handle.abort();
        }
    }
}

impl Jobs {
    fn lock(&self) -> Result<MutexGuard<'_, HashMap<Uuid, Job>>, ApiError> {
        self.0
            .lock()
            .map_err(|_| failure(anyhow::anyhow!("导出任务状态锁异常")))
    }
}

pub(in crate::operation_history::api) async fn create(
    AppState(state): AppState<Arc<State>>,
    Extension(jobs): Extension<Jobs>,
    headers: HeaderMap,
    Json(query): Json<ReportQuery>,
) -> Result<(StatusCode, Json<Receipt>), ApiError> {
    write_guard(&headers)?;
    if query.limit.is_some() || query.cursor.is_some() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "导出使用完整筛选范围"));
    }
    let selection = report_selection(&state, &headers, &query).await?;
    let credential = credential(&headers)?;
    let mut records = jobs.lock()?;
    if records.len() >= MAX_JOBS {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "导出任务已满，请稍后重试",
        ));
    }
    let (principal, owner) = (selection.principal.clone(), selection.owner.clone());
    let id = Uuid::new_v4();
    let deadline = Instant::now() + RETENTION;
    let background = jobs.clone();
    let handle = tokio::spawn(async move {
        let outcome = match WORKERS.acquire().await {
            Ok(_permit) => match csv::collect(state, selection).await {
                Ok(Some(contents)) => Outcome::Ready(contents),
                Ok(None) => Outcome::Failed("CSV 超过 16 MiB，请缩小筛选范围"),
                Err(error) => {
                    tracing::warn!(%id, %error, "后台流量报表导出失败");
                    Outcome::Failed("暂时无法导出流量报表，请重试")
                }
            },
            Err(_) => Outcome::Failed("导出服务已停止"),
        };
        if let Ok(mut records) = background.lock()
            && let Some(job) = records.get_mut(&id)
        {
            job.outcome = outcome;
        }
    })
    .abort_handle();
    // 任务状态和结果均按期回收，等待中的任务也会释放数据库查询预算。
    let jobs = Arc::downgrade(&jobs.0);
    let expiry = tokio::spawn(async move {
        tokio::time::sleep_until(deadline).await;
        if let Some(jobs) = jobs.upgrade()
            && let Ok(mut records) = jobs.lock()
            && let Some(job) = records.remove(&id)
        {
            job.abort();
        }
    })
    .abort_handle();
    let job = Job {
        principal,
        owner,
        credential,
        expiry,
        outcome: Outcome::Pending(handle),
    };
    let receipt = job.receipt(id);
    records.insert(id, job);
    Ok((StatusCode::ACCEPTED, Json(receipt)))
}

fn credential(headers: &HeaderMap) -> Result<[u8; 32], ApiError> {
    let value = headers
        .get(header::AUTHORIZATION)
        .map(|value| value.as_bytes())
        .or_else(|| session(headers).map(str::as_bytes))
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "管理会话已失效"))?;
    Ok(Sha256::digest(value).into())
}

fn authorized<'a>(
    job: Option<&'a Job>,
    principal: &str,
    admin: bool,
    headers: &HeaderMap,
) -> Result<&'a Job, ApiError> {
    let credential = credential(headers)?;
    job.filter(|job| {
        job.credential == credential
            && job.principal == principal
            && (admin || job.owner.as_deref() == Some(principal))
    })
    .ok_or(ApiError(StatusCode::NOT_FOUND, "导出任务不存在或已过期"))
}

pub(in crate::operation_history::api) async fn status(
    AppState(state): AppState<Arc<State>>,
    Extension(jobs): Extension<Jobs>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<([(header::HeaderName, &'static str); 1], Json<Receipt>), ApiError> {
    let account = auth(&state, &headers, Permission::Read).await?;
    let records = jobs.lock()?;
    let job = authorized(
        records.get(&id),
        &account.username,
        account.role == "admin",
        &headers,
    )?;
    let receipt = job.receipt(id);
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(receipt)))
}

pub(in crate::operation_history::api) async fn download(
    AppState(state): AppState<Arc<State>>,
    Extension(jobs): Extension<Jobs>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let account = auth(&state, &headers, Permission::Read).await?;
    let records = jobs.lock()?;
    let job = authorized(
        records.get(&id),
        &account.username,
        account.role == "admin",
        &headers,
    )?;
    let Outcome::Ready(contents) = &job.outcome else {
        return Err(ApiError(StatusCode::CONFLICT, "导出文件尚不可下载"));
    };
    Ok(csv::csv_response(Body::from(contents.clone())))
}

pub(in crate::operation_history::api) async fn remove(
    AppState(state): AppState<Arc<State>>,
    Extension(jobs): Extension<Jobs>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Read).await?;
    let mut records = jobs.lock()?;
    authorized(
        records.get(&id),
        &account.username,
        account.role == "admin",
        &headers,
    )?;
    if let Some(job) = records.remove(&id) {
        job.abort();
    }
    Ok(StatusCode::NO_CONTENT)
}

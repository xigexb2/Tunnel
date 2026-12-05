//! 系统管理员的备份接口及服务端存储边界。

use crate::{
    Api, ApiError, accounts,
    credential_input::{CredentialJson, Password},
    role_permissions::admin_session,
    write_guard,
};
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, FromRequestParts, Path},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{future::Future, pin::Pin, sync::Arc};
use tunnel_session::State;
use tunnel_storage::Account;
use uuid::Uuid;
use zeroize::Zeroizing;

mod settings;

use settings::SettingsInput;
pub use settings::{BackupDestination, BackupSchedule, BackupSettingsUpdate};

pub type BackupFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, BackupError>> + Send + 'a>>;

/// 调度层可对外表达的失败类别，内部错误由 HTTP 层统一返回通用提示
pub enum BackupError {
    Invalid(&'static str),
    NotFound,
    Conflict(&'static str),
    Unavailable(&'static str),
    Internal,
}

impl From<BackupError> for ApiError {
    fn from(error: BackupError) -> Self {
        match error {
            BackupError::Invalid(message) => Self(StatusCode::BAD_REQUEST, message),
            BackupError::NotFound => Self(StatusCode::NOT_FOUND, "找不到备份文件"),
            BackupError::Conflict(message) => Self(StatusCode::CONFLICT, message),
            BackupError::Unavailable(message) => Self(StatusCode::SERVICE_UNAVAILABLE, message),
            BackupError::Internal => Self(StatusCode::INTERNAL_SERVER_ERROR, "备份操作失败"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BackupStorage {
    Local,
    S3,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3Settings {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key_id: String,
    pub path_style: bool,
    pub secret_access_key: Option<Zeroizing<String>>,
}

/// 归档下载流，`size` 是压缩归档的字节数，用于 HTTP 内容长度
pub struct BackupDownload {
    pub filename: String,
    pub size: u64,
    pub body: Body,
}

/// 调度层负责作业队列、备份文件及存储凭据，HTTP 层负责鉴权和响应
pub trait BackupService: Send + Sync {
    /// 提供不含存储密钥的设置和任务快照
    fn snapshot(&self) -> BackupFuture<'_, Value>;
    /// 通过存储层提交更新，分区请求仅覆盖提交的设置项
    fn save(&self, update: BackupSettingsUpdate) -> BackupFuture<'_, Value>;
    /// 探测候选 S3 配置，结果不改变当前存储设置
    fn test(&self, s3: S3Settings) -> BackupFuture<'_, Value>;
    /// 受理新的手动备份，返回值用于查询实际任务结果
    fn create(&self) -> BackupFuture<'_, Value>;
    /// 删除指定备份记录及其对应存储对象
    fn remove(&self, id: Uuid) -> BackupFuture<'_, Value>;
    /// 受理全量覆盖恢复，调用方先完成当前管理员密码复核
    fn restore(&self, id: Uuid) -> BackupFuture<'_, Value>;
    /// 返回记录对应的压缩归档流，流的读取由 HTTP 响应接管
    fn download(&self, id: Uuid) -> BackupFuture<'_, BackupDownload>;
}

#[derive(Clone)]
pub struct BackupExtension(pub Arc<dyn BackupService>);

struct BackupRequest {
    state: Arc<State>,
    account: Account,
    service: Arc<dyn BackupService>,
}

impl FromRequestParts<Arc<State>> for BackupRequest {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<State>,
    ) -> Result<Self, Self::Rejection> {
        if !matches!(parts.method, Method::GET | Method::HEAD) {
            write_guard(&parts.headers)?;
        }
        let account = admin_session(state, &parts.headers).await?;
        let service = parts
            .extensions
            .get::<BackupExtension>()
            .map(|extension| Arc::clone(&extension.0))
            .ok_or(BackupError::Unavailable("备份服务暂不可用"))?;
        Ok(Self {
            state: Arc::clone(state),
            account,
            service,
        })
    }
}

impl BackupRequest {
    async fn revalidate(&self, headers: &HeaderMap) -> Result<(), ApiError> {
        let current = admin_session(&self.state, headers).await?;
        if current.username != self.account.username || current.revision != self.account.revision {
            return Err(ApiError(StatusCode::CONFLICT, "登录会话已变化，请重新确认"));
        }
        Ok(())
    }

    fn audit(&self, subject: &str, action: &'static str, reason: &'static str) {
        self.state
            .history
            .operation(&self.account.username, subject, action, reason);
    }
}

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/system/backup", get(snapshot))
        .route("/api/v1/system/backup/settings", post(save))
        .route("/api/v1/system/backup/test", post(test))
        .route(
            "/api/v1/system/backup/records",
            post(create).layer(DefaultBodyLimit::max(1024)),
        )
        .route("/api/v1/system/backup/records/{id}", delete(remove))
        .route("/api/v1/system/backup/records/{id}/download", get(download))
        .route("/api/v1/system/backup/records/{id}/restore", post(restore))
}

async fn snapshot(request: BackupRequest) -> Api {
    Ok(Json(request.service.snapshot().await?))
}

async fn save(
    request: BackupRequest,
    headers: HeaderMap,
    CredentialJson(input): CredentialJson<SettingsInput>,
) -> Api {
    let update = input.validate()?;
    request.revalidate(&headers).await?;
    let settings = request.service.save(update).await?;
    request.audit("system_backup", "save_backup_settings", "success");
    Ok(Json(settings))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestInput {
    s3: S3Settings,
}

async fn test(
    request: BackupRequest,
    headers: HeaderMap,
    CredentialJson(input): CredentialJson<TestInput>,
) -> Api {
    request.revalidate(&headers).await?;
    let result = request.service.test(input.s3).await?;
    request.audit("system_backup", "test_backup_storage", "success");
    Ok(Json(result))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInput {}

async fn create(
    request: BackupRequest,
    headers: HeaderMap,
    Json(_): Json<CreateInput>,
) -> Result<impl IntoResponse, ApiError> {
    request.revalidate(&headers).await?;
    let job = request.service.create().await?;
    request.audit("system_backup", "create_backup", "accepted");
    Ok((StatusCode::ACCEPTED, Json(job)))
}

async fn remove(request: BackupRequest, Path(id): Path<Uuid>) -> Api {
    let response = request.service.remove(id).await?;
    request.audit(&id.to_string(), "delete_backup", "success");
    Ok(Json(response))
}

async fn download(request: BackupRequest, Path(id): Path<Uuid>) -> Result<Response, ApiError> {
    let BackupDownload {
        filename,
        size,
        body,
    } = request.service.download(id).await?;
    // 下载名称只接受文件名字符，避免目录分隔符和响应头注入。
    if filename.is_empty()
        || filename.len() > 128
        || !filename.ends_with(".tar.gz")
        || !filename
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(BackupError::Internal.into());
    }
    let disposition = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
        .map_err(|_| BackupError::Internal)?;
    let length = HeaderValue::from_str(&size.to_string()).map_err(|_| BackupError::Internal)?;
    let mut response = Response::new(body);
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/gzip"),
    );
    headers.insert(header::CONTENT_DISPOSITION, disposition);
    headers.insert(header::CONTENT_LENGTH, length);
    request.audit(&id.to_string(), "download_backup", "accepted");
    Ok(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreInput {
    password: Password,
}

async fn restore(
    request: BackupRequest,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    CredentialJson(input): CredentialJson<RestoreInput>,
) -> Result<impl IntoResponse, ApiError> {
    let permit = Arc::clone(&request.state.login_gate)
        .try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "请稍后重试"))?;
    let hash = request.account.password.clone();
    let verified = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        accounts::verify(&hash, &input.password)
    })
    .await
    .map_err(|_| BackupError::Internal)?;
    if !verified {
        request.audit(&id.to_string(), "restore_backup", "password_mismatch");
        return Err(ApiError(StatusCode::FORBIDDEN, "当前密码不正确"));
    }
    // 密码校验完成后复核会话版本，防止校验期间的改密使旧授权继续生效。
    request.revalidate(&headers).await?;
    let job = request.service.restore(id).await?;
    request.audit(&id.to_string(), "restore_backup", "accepted");
    Ok((StatusCode::ACCEPTED, Json(job)))
}

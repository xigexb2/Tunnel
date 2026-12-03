//! 账号及设备启停，持久提交后撤销已接入的对应会话。

mod device_certificate;
pub(super) mod device_keys;

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, State as AppState},
    http::{HeaderMap, Method, StatusCode},
    routing::{get, patch, post},
};
use serde::Deserialize;
use serde_json::json;
use tunnel_authorization::Permission;
use tunnel_session::{State, history::now_ms};
use tunnel_storage::{AccessChange, Account, AccountAccessUpdate, DeviceAccessUpdate};
use uuid::Uuid;

use super::{
    Api, ApiError, SecurityPolicy,
    accounts::{auth, hash, session_account, verify},
    credential_input::{CredentialJson, Password},
    failure,
    role_permissions::{self, RolePermissions},
    write_guard,
};

const DEVICE_ACCESS_PATH: &str = "/api/v1/clients/{id}/access";

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/accounts/{username}", patch(update_account))
        .route(DEVICE_ACCESS_PATH, get(device_access).patch(update_device))
        .route(device_certificate::PATH, post(device_certificate::download))
        .layer(DefaultBodyLimit::max(4096))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountInput {
    expected_revision: String,
    password: Password,
    enabled: Option<bool>,
    role: Option<String>,
    reset_password: Option<Password>,
}

async fn update_account(
    AppState(state): AppState<Arc<State>>,
    Extension(policy): Extension<SecurityPolicy>,
    headers: HeaderMap,
    Path(username): Path<String>,
    CredentialJson(input): CredentialJson<AccountInput>,
) -> Api {
    write_guard(&headers)?;
    let revision = parse_revision(&input.expected_revision)?;
    if !(3..=40).contains(&username.len())
        || !username.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "账号名称无效"));
    }
    if input.enabled.is_none() && input.role.is_none() && input.reset_password.is_none() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "请选择修改的账号属性"));
    }
    if input
        .role
        .as_deref()
        .is_some_and(|role| !matches!(role, "maintainer" | "operator" | "viewer"))
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "账号角色无效"));
    }
    // 即使请求中途断开，也要完成已提交状态的会话撤销。
    tokio::spawn(async move {
        let _permit = state.login_gate.try_acquire().map_err(rate_limited)?;
        let actor = auth(&state, &headers, Permission::Accounts).await?;
        if let Some(password) = input.reset_password.as_ref() {
            policy.validate_password(password).await?;
        }
        let hash = confirm_password(actor.password, input.password, input.reset_password).await?;
        let _guard = state.mapping_gate.write().await;
        let current = auth(&state, &headers, Permission::Accounts).await?;
        verify_actor_revision(&actor.username, actor.revision, &current)?;
        let changed = state
            .db
            .set_account_access(
                &username,
                AccountAccessUpdate {
                    actor: &actor.username,
                    expected_revision: revision,
                    enabled: input.enabled,
                    role: input.role.as_deref(),
                    password_hash: hash.as_deref(),
                    now_ms: now_ms(),
                },
            )
            .await
            .map_err(failure)?;
        let (account, devices) = applied(changed, "账号不存在", "内置管理员受保护")?;
        state
            .sessions
            .lock()
            .await
            .retain(|_, session| session.username != username);
        state.stop_devices(&devices).await;
        Ok(Json(json!(account)))
    })
    .await
    .map_err(failure)?
}

async fn device_access(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(device): Path<Uuid>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let access = state
        .db
        .device_access(&account.username, &device.to_string())
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "设备不存在"))?;
    Ok(Json(json!(access)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceInput {
    expected_revision: String,
    password: Password,
    enabled: bool,
}

async fn update_device(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(device): Path<Uuid>,
    CredentialJson(input): CredentialJson<DeviceInput>,
) -> Api {
    write_guard(&headers)?;
    let revision = parse_revision(&input.expected_revision)?;
    tokio::spawn(async move {
        let _permit = state.login_gate.try_acquire().map_err(rate_limited)?;
        let actor = session_account(&state, &headers).await?;
        confirm_password(actor.password, input.password, None).await?;
        let _guard = state.mapping_gate.write().await;
        // 密码校验时不占写锁，在锁内重验会话和项目权限再落库。
        role_permissions::authorize(
            &permissions,
            &state,
            &headers,
            DEVICE_ACCESS_PATH,
            &Method::PATCH,
        )
        .await?;
        let owner = auth(&state, &headers, Permission::Configure).await?;
        let current = session_account(&state, &headers).await?;
        verify_actor_revision(&actor.username, actor.revision, &current)?;
        let device = device.to_string();
        let changed = state
            .db
            .set_device_access(
                &owner.username,
                &device,
                DeviceAccessUpdate {
                    actor: &actor.username,
                    expected_revision: revision,
                    enabled: input.enabled,
                    now_ms: now_ms(),
                },
            )
            .await
            .map_err(failure)?;
        let access = applied(changed, "设备不存在", "设备已永久吊销")?;
        if !access.enabled {
            state.stop_device(&device).await;
        }
        Ok(Json(json!(access)))
    })
    .await
    .map_err(failure)?
}

pub(super) async fn delete_device(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(device): Path<Uuid>,
) -> Api {
    use tunnel_storage::DeviceDeletion;

    write_guard(&headers)?;
    // 删除仅允许管理会话，角色权限由统一路由授权检查。
    if headers.contains_key(axum::http::header::AUTHORIZATION) {
        return Err(ApiError(StatusCode::FORBIDDEN, "删除设备需要管理会话"));
    }
    // 请求退出后也要终止已删除设备所持有的连接。
    tokio::spawn(async move {
        let _guard = state.mapping_gate.write().await;
        role_permissions::authorize(
            &permissions,
            &state,
            &headers,
            "/api/v1/clients/{id}",
            &Method::DELETE,
        )
        .await?;
        let actor = session_account(&state, &headers).await?;
        let owner = auth(&state, &headers, Permission::Configure).await?;
        match state
            .db
            .delete_device(&owner.username, &actor.username, device)
            .await
            .map_err(failure)?
        {
            DeviceDeletion::Deleted => {
                state.finalize_device_deletion(&device.to_string()).await;
                Ok(Json(json!({"deleted":true})))
            }
            DeviceDeletion::Missing => Err(ApiError(StatusCode::NOT_FOUND, "设备不存在")),
            DeviceDeletion::Referenced(message) => Err(ApiError(StatusCode::CONFLICT, message)),
        }
    })
    .await
    .map_err(failure)?
}

async fn confirm_password(
    snapshot: String,
    supplied: Password,
    reset: Option<Password>,
) -> Result<Option<String>, ApiError> {
    tokio::task::spawn_blocking(move || {
        if !verify(&snapshot, &supplied) {
            return Err(ApiError(StatusCode::FORBIDDEN, "当前密码不正确"));
        }
        reset
            .as_deref()
            .map(|value| hash(value))
            .transpose()
            .map_err(failure)
    })
    .await
    .map_err(failure)?
}

fn parse_revision(raw: &str) -> Result<i64, ApiError> {
    raw.parse::<i64>()
        .ok()
        .filter(|number| *number >= 0 && number.to_string() == raw)
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "授权版本无效"))
}

fn verify_actor_revision(username: &str, revision: i64, current: &Account) -> Result<(), ApiError> {
    if current.username == username && current.revision == revision {
        return Ok(());
    }
    Err(ApiError(
        StatusCode::CONFLICT,
        "当前账号已更新，请重新确认密码",
    ))
}

fn applied<T>(
    change: AccessChange<T>,
    missing: &'static str,
    protected: &'static str,
) -> Result<T, ApiError> {
    match change {
        AccessChange::Applied(value) => Ok(value),
        AccessChange::Missing => Err(ApiError(StatusCode::NOT_FOUND, missing)),
        AccessChange::Conflict => Err(ApiError(
            StatusCode::CONFLICT,
            "授权版本已变更，请刷新后重试",
        )),
        AccessChange::Protected => Err(ApiError(StatusCode::CONFLICT, protected)),
    }
}

fn rate_limited(_: tokio::sync::TryAcquireError) -> ApiError {
    ApiError(StatusCode::TOO_MANY_REQUESTS, "请稍后重试")
}

//! 设备轮换管理接口，所有操作由所属账号按资源权限访问。

use crate::{Api, ApiError, failure, write_guard};
use crate::{
    accounts::{
        auth, session_account,
        totp::{SensitiveProof, confirm_sensitive},
    },
    credential_input::CredentialJson,
    role_permissions::{self, RolePermissions},
};
use axum::{
    Extension, Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, Method, StatusCode},
    routing::{get, patch, post},
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::{DeviceRotationError, RotationAction};
use uuid::Uuid;

const REVOKE_PATH: &str = "/api/v1/clients/{id}/revoke";

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/clients/{id}/rotation", get(inspect))
        .route("/api/v1/clients/{id}/rotate", post(start))
        .route("/api/v1/clients/{id}/rotation-policy", patch(policy))
        .route(REVOKE_PATH, post(revoke))
        .route(
            "/api/v1/clients/{id}/rotation/{operation}/actions",
            post(action),
        )
}

async fn revoke(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    CredentialJson(input): CredentialJson<SensitiveProof>,
) -> Api {
    write_guard(&headers)?;
    let id = id.to_string();
    // 请求断开后仍须把已提交的吊销通知到数据面。
    let record = tokio::spawn(async move {
        let _permit = state
            .login_gate
            .try_acquire()
            .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "请稍后重试"))?;
        let actor = session_account(&state, &headers).await?;
        confirm_sensitive(&state, &actor, input).await?;
        // 获取写锁后重新验证登录账号与操作权限，再按设备归属执行吊销。
        let _guard = state.mapping_gate.write().await;
        role_permissions::authorize(&permissions, &state, &headers, REVOKE_PATH, &Method::POST)
            .await?;
        let current = session_account(&state, &headers).await?;
        if current.username != actor.username || current.revision != actor.revision {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "当前账号已更新，请重新验证身份",
            ));
        }
        let account = auth(&state, &headers, Permission::Configure).await?;
        let record = state
            .db
            .revoke_device(&account.username, &actor.username, &id)
            .await
            .map_err(error)?;
        state.stop_device(&id).await;
        state
            .history
            .operation(&account.username, &id, "revoke", "device");
        Ok::<_, ApiError>(record)
    })
    .await
    .map_err(failure)??;
    Ok(Json(json!(record)))
}

async fn inspect(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let view = state
        .db
        .device_rotation(&account.username, &id.to_string())
        .await
        .map_err(error)?;
    Ok(Json(json!(view)))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Start {
    pub(crate) expected_generation: Option<i64>,
    pub(crate) idempotency_key: Option<Uuid>,
}

pub(crate) async fn start(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    input: Option<Json<Start>>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let input = input.map(|Json(input)| input).unwrap_or_default();
    let id = id.to_string();
    let operation = state
        .db
        .start_device_rotation(
            &account.username,
            &id,
            input.expected_generation,
            input.idempotency_key,
        )
        .await
        .map_err(error)?;
    state
        .history
        .operation(&account.username, &id, "rotate", "device");
    Ok(Json(
        json!({"pending":operation.pending(), "operation":operation}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    pub(crate) enabled: bool,
    pub(crate) renew_before_seconds: i64,
    pub(crate) expected_version: i64,
}

pub(crate) async fn policy(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<Policy>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let policy = state
        .db
        .update_device_rotation_policy(
            &account.username,
            &id.to_string(),
            input.enabled,
            input.renew_before_seconds,
            input.expected_version,
        )
        .await
        .map_err(error)?;
    state.history.operation(
        &account.username,
        &id.to_string(),
        "update_rotation_policy",
        "device",
    );
    Ok(Json(json!(policy)))
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Action {
    Cancel,
    Retry,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActionInput {
    pub(crate) action: Action,
}

pub(crate) async fn action(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path((id, operation)): Path<(Uuid, Uuid)>,
    Json(input): Json<ActionInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let audit_action = match input.action {
        Action::Cancel => "cancel_rotation",
        Action::Retry => "retry_rotation",
    };
    let action = match input.action {
        Action::Cancel => RotationAction::Cancel,
        Action::Retry => RotationAction::Retry,
    };
    let operation = state
        .db
        .device_rotation_action(
            &account.username,
            &id.to_string(),
            &operation.to_string(),
            action,
        )
        .await
        .map_err(error)?;
    state
        .history
        .operation(&account.username, &id.to_string(), audit_action, "device");
    Ok(Json(
        json!({"pending":operation.pending(), "operation":operation}),
    ))
}

pub(crate) fn error(error: DeviceRotationError) -> ApiError {
    match error {
        DeviceRotationError::Missing => ApiError(StatusCode::NOT_FOUND, "设备或轮换操作不存在"),
        DeviceRotationError::Conflict(message) => ApiError(StatusCode::CONFLICT, message),
        DeviceRotationError::Storage(error) => failure(error),
    }
}

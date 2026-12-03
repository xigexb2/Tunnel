//! 网关轮换管理查询使用平台运维权限，写入复核资源授权和独立身份。

use super::authorization::{Resource, RotationAuthorization, rotation_account};
use super::{GatewayRotation, next_at};
use crate::credential_input::{CredentialJson, Password};
use crate::{Api, ApiError, failure};
use axum::{
    Extension, Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tunnel_gateway::TransportTokenStatus;
use tunnel_pki::ServerCertificate;
use tunnel_session::State;
use tunnel_storage::gateway_rotation::{GatewayRotationOperation, GatewayRotationPolicy};
use uuid::Uuid;

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/rotation-capabilities", get(capabilities))
        .route("/api/v1/gateway-rotation", get(status).post(queue))
        .route(
            "/api/v1/gateway-rotation/policy",
            axum::routing::patch(policy),
        )
        .route("/api/v1/gateway-rotation/{id}", get(operation))
        .route("/api/v1/gateway-rotation/{id}/actions", post(action))
        .merge(super::material::router())
        .merge(super::operations::router())
        .merge(super::public_certificate::router())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Queue {
    pub(super) expected_generation: String,
    pub(super) idempotency_key: String,
    pub(super) action: String,
    pub(super) password: Password,
    pub(super) verification_code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SetPolicy {
    pub(super) enabled: bool,
    pub(super) interval_secs: i64,
    pub(super) version: i64,
    pub(super) password: Password,
    pub(super) verification_code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OperationAction {
    pub(super) action: String,
    pub(super) password: Password,
    pub(super) verification_code: String,
    pub(super) idempotency_key: Option<String>,
}

async fn capabilities(
    AppState(state): AppState<Arc<State>>,
    Extension(authorization): Extension<RotationAuthorization>,
    headers: HeaderMap,
) -> Api {
    let account = rotation_account(&state, &headers).await?;
    Ok(Json(json!({
        "second_factor": "totp",
        "resources": authorization.capabilities(&account.username),
    })))
}

async fn status(
    AppState(state): AppState<Arc<State>>,
    Extension(runtime): Extension<Arc<GatewayRotation>>,
    Extension(transport_token): Extension<TransportTokenStatus>,
    headers: HeaderMap,
) -> Api {
    rotation_account(&state, &headers).await?;
    let cert = runtime.active.read().await.certificate.clone();
    let (policy, operations) = tokio::try_join!(
        state.db.gateway_rotation_policy(),
        state.db.gateway_rotation_operations(),
    )
    .map_err(failure)?;
    Ok(Json(json!({
        "active": cert,
        "policy": policy_view(&policy, &cert),
        "operations": operations.iter().map(|op| operation_view(op, &cert)).collect::<Vec<_>>(),
        "transport_token": transport_token.snapshot(),
        "capabilities": [
            {"resource": "gateway_leaf", "mode": "automatic_and_manual", "reason": "由 Tunnel CA 证书签发。轮换后，新连接会使用新网关证书"},
            {"resource": "intermediate_ca", "mode": "managed_workflow", "reason": "可用根 CA 自动或手动轮换 Tunnel CA 证书，也可部署已签发的新证书"},
            {"resource": "trust_root", "mode": "managed_workflow", "reason": "更换根 CA 时，先让客户端信任新根 CA，换证后再移除旧根 CA"},
            {"resource": "wrapping_key", "mode": "managed_workflow", "reason": "加载新密钥后，可分批重新加密并检查已保存的通知凭据"},
            {"resource": "external_credentials", "mode": "manual_external", "reason": "在对应的外部服务中更换并验证凭据"},
            {"resource": "console_password", "mode": "self_service", "reason": "可以在账号设置中修改管理台登录密码"}
        ]
    })))
}

pub(super) async fn operation(
    AppState(state): AppState<Arc<State>>,
    Extension(runtime): Extension<Arc<GatewayRotation>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    rotation_account(&state, &headers).await?;
    let op = load_operation(&state, &id).await?;
    let cert = runtime.active.read().await;
    Ok(Json(operation_view(&op, &cert.certificate)))
}

pub(super) async fn queue(
    AppState(state): AppState<Arc<State>>,
    Extension(runtime): Extension<Arc<GatewayRotation>>,
    Extension(authorization): Extension<RotationAuthorization>,
    headers: HeaderMap,
    CredentialJson(input): CredentialJson<Queue>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let account = rotation_account(&state, &headers).await?;
    if !matches!(input.action.as_str(), "renew" | "rekey") {
        return Err(ApiError(StatusCode::BAD_REQUEST, "轮换方式无效"));
    }
    validate_key(&input.idempotency_key)?;
    if input.expected_generation.len() != 43 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "预期证书代次无效"));
    }
    authorization
        .verify(
            &state,
            &headers,
            &account,
            Resource::GatewayLeaf,
            input.password,
            &input.verification_code,
        )
        .await?;
    let active = runtime.active.read().await;
    let id = state
        .db
        .queue_gateway_rotation(
            &input.expected_generation,
            &active.certificate.generation,
            &input.action,
            (&account.username, &input.idempotency_key),
            None,
        )
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::CONFLICT, "证书代次或轮换意图已变化"))?;
    runtime.wake.notify_one();
    Ok((StatusCode::ACCEPTED, Json(json!({"operation_id": id}))))
}

pub(super) async fn policy(
    AppState(state): AppState<Arc<State>>,
    Extension(runtime): Extension<Arc<GatewayRotation>>,
    Extension(authorization): Extension<RotationAuthorization>,
    headers: HeaderMap,
    CredentialJson(input): CredentialJson<SetPolicy>,
) -> Api {
    let account = rotation_account(&state, &headers).await?;
    if !(3600..=43200).contains(&input.interval_secs) || input.version < 1 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "策略周期必须为 3600 至 43200 秒",
        ));
    }
    authorization
        .verify(
            &state,
            &headers,
            &account,
            Resource::GatewayPolicy,
            input.password,
            &input.verification_code,
        )
        .await?;
    if !state
        .db
        .set_gateway_rotation_policy(input.enabled, input.interval_secs, input.version)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(StatusCode::CONFLICT, "轮换策略已变化，请刷新"));
    }
    runtime.wake.notify_one();
    let policy = state.db.gateway_rotation_policy().await.map_err(failure)?;
    let active = runtime.active.read().await;
    Ok(Json(policy_view(&policy, &active.certificate)))
}

pub(super) async fn action(
    AppState(state): AppState<Arc<State>>,
    Extension(runtime): Extension<Arc<GatewayRotation>>,
    Extension(authorization): Extension<RotationAuthorization>,
    headers: HeaderMap,
    Path(id): Path<String>,
    CredentialJson(input): CredentialJson<OperationAction>,
) -> Api {
    let account = rotation_account(&state, &headers).await?;
    authorization
        .verify(
            &state,
            &headers,
            &account,
            Resource::GatewayLeaf,
            input.password,
            &input.verification_code,
        )
        .await?;
    let op = load_operation(&state, &id).await?;
    let operation_id = match input.action.as_str() {
        "cancel" => {
            if op.status != "cancelled"
                && !state
                    .db
                    .cancel_gateway_rotation(&op.id)
                    .await
                    .map_err(failure)?
            {
                return Err(ApiError(StatusCode::CONFLICT, "当前阶段无法取消轮换"));
            }
            op.id
        }
        "retry" if op.status == "failed" => {
            let key = input.idempotency_key.as_deref().unwrap_or_default();
            validate_key(key)?;
            let active = runtime.active.read().await;
            state
                .db
                .queue_gateway_rotation(
                    &op.expected_generation,
                    &active.certificate.generation,
                    &op.action,
                    (&account.username, key),
                    None,
                )
                .await
                .map_err(failure)?
                .ok_or(ApiError(StatusCode::CONFLICT, "证书代次或轮换意图已变化"))?
        }
        "retry" => return Err(ApiError(StatusCode::CONFLICT, "当前阶段无法重试轮换")),
        _ => return Err(ApiError(StatusCode::BAD_REQUEST, "轮换操作无效")),
    };
    runtime.wake.notify_one();
    Ok(Json(json!({"operation_id": operation_id})))
}

pub(super) async fn load_operation(
    state: &State,
    id: &str,
) -> Result<GatewayRotationOperation, ApiError> {
    if Uuid::parse_str(id).is_err() {
        return Err(ApiError(StatusCode::NOT_FOUND, "轮换记录不存在"));
    }
    state
        .db
        .gateway_rotation_operation(id)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "轮换记录不存在"))
}

pub(super) fn validate_key(key: &str) -> Result<(), ApiError> {
    if !(8..=80).contains(&key.len())
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "幂等键格式无效"));
    }
    Ok(())
}

fn policy_view(policy: &GatewayRotationPolicy, cert: &ServerCertificate) -> Value {
    json!({"enabled": policy.enabled != 0, "interval_secs": policy.interval_secs,
        "version": policy.version, "next_at": next_at(policy, cert)})
}

pub(super) fn operation_view(op: &GatewayRotationOperation, cert: &ServerCertificate) -> Value {
    json!({
        "id": op.id, "expected_generation": op.expected_generation, "generation": op.generation,
        "trigger": op.trigger_kind, "actor": op.actor, "action": op.action, "status": op.status,
        "requested_at": op.requested_at, "updated_at": op.updated_at, "error": op.error,
        "can_cancel": matches!(op.status.as_str(), "queued" | "preparing" | "verifying"),
        "can_retry": op.status == "failed" && op.expected_generation == cert.generation
    })
}

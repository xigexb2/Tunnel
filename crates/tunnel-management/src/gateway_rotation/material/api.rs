//! 材料接口只接受已部署的签发来源和密钥代次，不接收私钥或文件路径

use super::{MaterialRotation, TRANSPORT_TOKEN, TRUST, WRAPPING};
use crate::credential_input::{CredentialJson, Password};
use crate::{
    Api, ApiError, failure,
    gateway_rotation::{
        api::validate_key,
        authorization::{Resource, RotationAuthorization, rotation_account},
    },
};
use axum::{
    Extension, Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tunnel_session::State;
use tunnel_storage::material_rotation::Request;

pub(in crate::gateway_rotation) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/material-rotation", get(status).post(queue))
        .route("/api/v1/material-rotation/{id}/actions", post(action))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::gateway_rotation) struct Queue {
    pub(in crate::gateway_rotation) resource: String,
    pub(in crate::gateway_rotation) action: String,
    pub(in crate::gateway_rotation) expected_generation: String,
    pub(in crate::gateway_rotation) idempotency_key: String,
    pub(in crate::gateway_rotation) confirmed: bool,
    pub(in crate::gateway_rotation) password: Password,
    pub(in crate::gateway_rotation) verification_code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::gateway_rotation) struct Action {
    pub(in crate::gateway_rotation) action: String,
    pub(in crate::gateway_rotation) idempotency_key: Option<String>,
    #[serde(default)]
    pub(in crate::gateway_rotation) confirmed: bool,
    pub(in crate::gateway_rotation) password: Password,
    pub(in crate::gateway_rotation) verification_code: String,
}

async fn status(
    AppState(state): AppState<Arc<State>>,
    Extension(material): Extension<Arc<MaterialRotation>>,
    headers: HeaderMap,
) -> Api {
    rotation_account(&state, &headers).await?;
    let wrapping = material.versioned_cipher().map(|(cipher, key_count)| {
        json!({
            "generation": cipher.active_id(), "key_count": key_count,
            "auto_rewrap": material.auto_rewrap,
            "successor_configured": material.successor_keyring.is_some(),
        })
    });
    let trust = material.trust.as_ref().map(|trust| {
        json!({
            "generation": trust.generation, "active": trust.active.as_ref(),
            "successor_configured": trust.successor.is_some(),
            "successor_source": trust.successor.as_ref().map(|source| source.source()),
            "signer_rejected": trust.signer_rejected,
            "automatic_reopen": material.managed.is_some() && trust.same_root_successor,
            "automatic_activation_at": trust.schedule.as_ref().map(|schedule| schedule.due_at),
            "automatic_schedule_error": trust.automatic_schedule_error,
        })
    });
    let transport_token = material.transport_token_status();
    let operations = state.db.material_rotations().await.map_err(failure)?;
    Ok(Json(
        json!({"wrapping": wrapping, "trust": trust, "transport_token": transport_token,
            "managed": material.managed.is_some(), "operations": operations}),
    ))
}

pub(in crate::gateway_rotation) async fn queue(
    AppState(state): AppState<Arc<State>>,
    Extension(material): Extension<Arc<MaterialRotation>>,
    Extension(authorization): Extension<RotationAuthorization>,
    headers: HeaderMap,
    CredentialJson(input): CredentialJson<Queue>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let account = rotation_account(&state, &headers).await?;
    validate_key(&input.idempotency_key)?;
    if !(1..=64).contains(&input.expected_generation.len()) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "预期材料代次无效"));
    }
    let (resource, action) = select(&material, &input.resource, &input.action, input.confirmed)?;
    authorization
        .verify(
            &state,
            &headers,
            &account,
            permission_for(resource)?,
            input.password,
            &input.verification_code,
        )
        .await?;
    enqueue(
        &state,
        &material,
        Request {
            resource,
            action,
            actor: &account.username,
            request_key: &input.idempotency_key,
            source: "manual",
            expected_generation: &input.expected_generation,
        },
    )
    .await
}

fn permission_for(resource: &str) -> Result<Resource, ApiError> {
    match resource {
        TRUST => Ok(Resource::PkiTrust),
        WRAPPING => Ok(Resource::WrappingKey),
        TRANSPORT_TOKEN => Ok(Resource::TransportToken),
        _ => Err(ApiError(StatusCode::BAD_REQUEST, "材料轮换资源无效")),
    }
}

fn select(
    material: &MaterialRotation,
    resource: &str,
    action: &str,
    confirmed: bool,
) -> Result<(&'static str, &'static str), ApiError> {
    Ok(match (resource, action) {
        (WRAPPING, "rewrap") => (WRAPPING, "rewrap"),
        (WRAPPING, "verify") => (WRAPPING, "verify"),
        (WRAPPING, "publish") if material.successor_keyring.is_some() => (WRAPPING, "publish"),
        (WRAPPING, "generate") if material.managed.is_some() => (WRAPPING, "generate"),
        (TRUST, "trust")
            if !material
                .trust
                .as_ref()
                .and_then(|trust| trust.successor.as_ref())
                .is_some_and(|source| !source.can_prepare_overlap()) =>
        {
            (TRUST, "trust")
        }
        (TRUST, "activate") if confirmed => (TRUST, "activate"),
        (TRUST, "retire") if confirmed => (TRUST, "retire"),
        (TRANSPORT_TOKEN, "rotate") if confirmed => (TRANSPORT_TOKEN, "rotate"),
        (TRANSPORT_TOKEN, "retire") if confirmed => (TRANSPORT_TOKEN, "retire"),
        _ => return Err(ApiError(StatusCode::BAD_REQUEST, "轮换操作无效或缺少确认")),
    })
}

pub(in crate::gateway_rotation) async fn action(
    AppState(state): AppState<Arc<State>>,
    Extension(material): Extension<Arc<MaterialRotation>>,
    Extension(authorization): Extension<RotationAuthorization>,
    headers: HeaderMap,
    Path(id): Path<uuid::Uuid>,
    CredentialJson(input): CredentialJson<Action>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let account = rotation_account(&state, &headers).await?;
    let operation = state
        .db
        .material_rotation(&id.to_string())
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "材料轮换记录不存在"))?;
    authorization
        .verify(
            &state,
            &headers,
            &account,
            permission_for(&operation.resource)?,
            input.password,
            &input.verification_code,
        )
        .await?;
    match input.action.as_str() {
        "cancel" => {
            if operation.status != "cancelled"
                && !state
                    .db
                    .transition_queued_material(&operation, "cancelled")
                    .await
                    .map_err(failure)?
            {
                return Err(ApiError(StatusCode::CONFLICT, "当前阶段无法取消轮换"));
            }
            Ok((StatusCode::OK, Json(json!({"operation_id": operation.id}))))
        }
        "retry" if matches!(operation.status.as_str(), "failed" | "cancelled") => {
            let key = input.idempotency_key.as_deref().unwrap_or_default();
            validate_key(key)?;
            let (resource, action) = select(
                &material,
                &operation.resource,
                &operation.action,
                input.confirmed,
            )?;
            enqueue(
                &state,
                &material,
                Request {
                    resource,
                    action,
                    actor: &account.username,
                    request_key: key,
                    source: "manual",
                    expected_generation: &operation.expected_generation,
                },
            )
            .await
        }
        "retry" => Err(ApiError(StatusCode::CONFLICT, "当前阶段无法重试轮换")),
        _ => Err(ApiError(StatusCode::BAD_REQUEST, "轮换操作无效")),
    }
}

async fn enqueue(
    state: &State,
    material: &MaterialRotation,
    request: Request<'_>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let token_status;
    let active = if request.resource == TRANSPORT_TOKEN {
        token_status = material.transport_token_status();
        if !token_status.managed {
            return Err(ApiError(StatusCode::CONFLICT, "外部口令材料等待运维更新"));
        }
        Some(token_status.generation.as_str())
    } else if request.resource == WRAPPING {
        material
            .versioned_cipher()
            .map(|(cipher, _)| cipher.active_id())
    } else {
        material
            .trust
            .as_ref()
            .filter(|trust| request.action == "retire" || trust.successor.is_some())
            .map(|trust| trust.generation.as_str())
    };
    let active = active.ok_or(ApiError(
        StatusCode::CONFLICT,
        "当前部署尚未提供可用的轮换材料",
    ))?;
    let id = state
        .db
        .queue_material_rotation(request, active)
        .await
        .map_err(failure)?
        .ok_or(ApiError(
            StatusCode::CONFLICT,
            "轮换代次已变化或已有操作正在执行",
        ))?;
    Ok((StatusCode::ACCEPTED, Json(json!({"operation_id": id}))))
}

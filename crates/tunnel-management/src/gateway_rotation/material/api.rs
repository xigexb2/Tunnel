//! 材料接口只接受已部署的签发来源和密钥代次，不接收私钥或文件路径

use super::{MaterialRotation, TRUST, WRAPPING};
use crate::{
    Api, ApiError, accounts, failure,
    gateway_rotation::api::{validate_key, verify_admin},
};
use axum::{
    Extension, Json, Router,
    extract::State as AppState,
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::material_rotation::Request;

pub(in crate::gateway_rotation) fn router() -> Router<Arc<State>> {
    Router::new().route("/api/v1/material-rotation", get(status).post(queue))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Queue {
    resource: String,
    action: String,
    expected_generation: String,
    idempotency_key: String,
    confirmed: bool,
    password: String,
}

async fn status(
    AppState(state): AppState<Arc<State>>,
    Extension(material): Extension<Arc<MaterialRotation>>,
    headers: HeaderMap,
) -> Api {
    accounts::auth(&state, &headers, Permission::Accounts).await?;
    let wrapping = material.versioned_cipher().map(|(cipher, key_count)| {
        json!({
            "generation": cipher.active_id(), "key_count": key_count,
            "auto_rewrap": material.auto_rewrap,
            "successor_configured": material.successor_keyring.is_some(),
        })
    });
    let trust = material.trust.as_ref().map(|trust| {
        json!({
            "generation": trust.generation, "active": trust.active,
            "successor_configured": trust.successor.is_some(),
        })
    });
    let operations = state.db.material_rotations().await.map_err(failure)?;
    Ok(Json(
        json!({"wrapping": wrapping, "trust": trust, "managed": material.managed.is_some(), "operations": operations}),
    ))
}

async fn queue(
    AppState(state): AppState<Arc<State>>,
    Extension(material): Extension<Arc<MaterialRotation>>,
    headers: HeaderMap,
    Json(input): Json<Queue>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let (resource, action) = match (input.resource.as_str(), input.action.as_str()) {
        (WRAPPING, "rewrap") => (WRAPPING, "rewrap"),
        (WRAPPING, "verify") => (WRAPPING, "verify"),
        (WRAPPING, "publish") if material.successor_keyring.is_some() => (WRAPPING, "publish"),
        (TRUST, "trust") => (TRUST, "trust"),
        (TRUST, "activate") if input.confirmed => (TRUST, "activate"),
        (TRUST, "retire") if input.confirmed => (TRUST, "retire"),
        _ => return Err(ApiError(StatusCode::BAD_REQUEST, "轮换操作无效或缺少确认")),
    };
    validate_key(&input.idempotency_key)?;
    if !(1..=64).contains(&input.expected_generation.len()) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "预期材料代次无效"));
    }
    let actor = verify_admin(&state, &headers, input.password).await?;
    let active = if resource == WRAPPING {
        material
            .versioned_cipher()
            .map(|(cipher, _)| cipher.active_id())
    } else {
        material
            .trust
            .as_ref()
            .filter(|trust| action == "retire" || trust.successor.is_some())
            .map(|trust| trust.generation.as_str())
    };
    let active = active.ok_or(ApiError(
        StatusCode::CONFLICT,
        "当前部署尚未提供可用的轮换材料",
    ))?;
    let id = state
        .db
        .queue_material_rotation(
            Request {
                resource,
                action,
                actor: &actor,
                request_key: &input.idempotency_key,
                source: "manual",
                expected_generation: &input.expected_generation,
            },
            active,
        )
        .await
        .map_err(failure)?
        .ok_or(ApiError(
            StatusCode::CONFLICT,
            "轮换代次已变化或已有操作正在执行",
        ))?;
    Ok((StatusCode::ACCEPTED, Json(json!({"operation_id": id}))))
}

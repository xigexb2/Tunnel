//! 统一轮换入口沿用各资源的授权和持久化事务，归一化实际操作状态。

use super::{
    GatewayRotation, MaterialRotation, RotationAuthorization, api, authorization::rotation_account,
    material,
};
use crate::credential_input::{CredentialJson, Password, RotationJson, invalid};
use crate::{Api, ApiError, device_rotation};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, patch, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use tunnel_session::State;
use uuid::Uuid;

mod query;
use query::{find_material, inspect};

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/rotation-operations", post(queue))
        .route("/api/v1/rotation-operations/{id}", get(inspect))
        .route("/api/v1/rotation-operations/{id}/actions", post(action))
        .route("/api/v1/rotation-policies/{resource}", patch(policy))
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Resource {
    Device,
    GatewayLeaf,
    PkiTrust,
    WrappingKey,
    TransportToken,
}

impl Resource {
    fn name(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::GatewayLeaf => "gateway_leaf",
            Self::PkiTrust => "pki_trust",
            Self::WrappingKey => "wrapping_key",
            Self::TransportToken => "transport_token",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    resource: Resource,
    device_id: Option<Uuid>,
}

impl Scope {
    fn device(&self) -> Result<Uuid, ApiError> {
        self.device_id.ok_or(ApiError(
            StatusCode::BAD_REQUEST,
            "设备轮换须指定 device_id",
        ))
    }

    fn global(&self) -> Result<(), ApiError> {
        if self.device_id.is_some() {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "该轮换资源不接受 device_id",
            ));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Queue {
    resource: Resource,
    device_id: Option<Uuid>,
    action: String,
    expected_generation: String,
    idempotency_key: String,
    #[serde(default)]
    confirmed: bool,
    password: Option<Password>,
    verification_code: Option<String>,
}

type Accepted = Result<(StatusCode, Json<Value>), ApiError>;

async fn queue(
    state: AppState<Arc<State>>,
    gateway: Option<Extension<Arc<GatewayRotation>>>,
    materials: Option<Extension<Arc<MaterialRotation>>>,
    authorization: Extension<RotationAuthorization>,
    headers: HeaderMap,
    RotationJson(input, encrypted): RotationJson<Queue>,
) -> Accepted {
    let scope = Scope {
        resource: input.resource,
        device_id: input.device_id,
    };
    if matches!(scope.resource, Resource::Device) {
        if input.password.is_some() || input.verification_code.is_some() {
            return Err(invalid());
        }
        if input.action != "rekey" {
            return Err(ApiError(StatusCode::BAD_REQUEST, "设备仅支持换钥轮换"));
        }
        let generation = input
            .expected_generation
            .parse::<i64>()
            .ok()
            .filter(|value| *value > 0)
            .ok_or(ApiError(StatusCode::BAD_REQUEST, "设备证书代次无效"))?;
        let key = Uuid::parse_str(&input.idempotency_key)
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "幂等键须为 UUID"))?;
        let start = device_rotation::Start {
            expected_generation: Some(generation),
            idempotency_key: Some(key),
        };
        let Json(operation) =
            device_rotation::start(state, headers, Path(scope.device()?), Some(Json(start)))
                .await?;
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({"operation_id": operation["operation"]["id"]})),
        ));
    }

    scope.global()?;
    let (password, verification_code) =
        verification(encrypted, input.password, input.verification_code)?;
    if matches!(scope.resource, Resource::GatewayLeaf) {
        let input = api::Queue {
            expected_generation: input.expected_generation,
            idempotency_key: input.idempotency_key,
            action: input.action,
            password,
            verification_code,
        };
        return api::queue(
            state,
            available(gateway)?,
            authorization,
            headers,
            CredentialJson(input),
        )
        .await;
    }
    let input = material::api::Queue {
        resource: scope.resource.name().to_owned(),
        action: input.action,
        expected_generation: input.expected_generation,
        idempotency_key: input.idempotency_key,
        confirmed: input.confirmed,
        password,
        verification_code,
    };
    material::api::queue(
        state,
        available(materials)?,
        authorization,
        headers,
        CredentialJson(input),
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    action: String,
    idempotency_key: Option<String>,
    #[serde(default)]
    confirmed: bool,
    password: Option<Password>,
    verification_code: Option<String>,
}

async fn action(
    state: AppState<Arc<State>>,
    gateway: Option<Extension<Arc<GatewayRotation>>>,
    materials: Option<Extension<Arc<MaterialRotation>>>,
    authorization: Extension<RotationAuthorization>,
    (headers, Path(id), Query(scope)): (HeaderMap, Path<Uuid>, Query<Scope>),
    RotationJson(input, encrypted): RotationJson<Action>,
) -> Accepted {
    if matches!(scope.resource, Resource::Device) {
        if input.password.is_some() || input.verification_code.is_some() {
            return Err(invalid());
        }
        let action = match input.action.as_str() {
            "cancel" => device_rotation::Action::Cancel,
            "retry" => device_rotation::Action::Retry,
            _ => return Err(ApiError(StatusCode::BAD_REQUEST, "轮换操作无效")),
        };
        let Json(operation) = device_rotation::action(
            state,
            headers,
            Path((scope.device()?, id)),
            Json(device_rotation::ActionInput { action }),
        )
        .await?;
        return Ok((
            StatusCode::OK,
            Json(json!({"operation_id": operation["operation"]["id"]})),
        ));
    }

    scope.global()?;
    let (password, verification_code) =
        verification(encrypted, input.password, input.verification_code)?;
    if matches!(scope.resource, Resource::GatewayLeaf) {
        let input = api::OperationAction {
            action: input.action,
            password,
            verification_code,
            idempotency_key: input.idempotency_key,
        };
        let response = api::action(
            state,
            available(gateway)?,
            authorization,
            headers,
            Path(id.to_string()),
            CredentialJson(input),
        )
        .await?;
        return Ok((StatusCode::OK, response));
    }
    rotation_account(&state, &headers).await?;
    find_material(&state, scope.resource, id).await?;
    let input = material::api::Action {
        action: input.action,
        idempotency_key: input.idempotency_key,
        confirmed: input.confirmed,
        password,
        verification_code,
    };
    material::api::action(
        state,
        available(materials)?,
        authorization,
        headers,
        Path(id),
        CredentialJson(input),
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    device_id: Option<Uuid>,
    enabled: bool,
    interval_seconds: i64,
    expected_version: i64,
    password: Option<Password>,
    verification_code: Option<String>,
}

async fn policy(
    state: AppState<Arc<State>>,
    gateway: Option<Extension<Arc<GatewayRotation>>>,
    authorization: Extension<RotationAuthorization>,
    headers: HeaderMap,
    Path(resource): Path<Resource>,
    RotationJson(input, encrypted): RotationJson<Policy>,
) -> Api {
    let scope = Scope {
        resource,
        device_id: input.device_id,
    };
    match scope.resource {
        Resource::Device => {
            if input.password.is_some() || input.verification_code.is_some() {
                return Err(invalid());
            }
            let policy = device_rotation::Policy {
                enabled: input.enabled,
                renew_before_seconds: input.interval_seconds,
                expected_version: input.expected_version,
            };
            device_rotation::policy(state, headers, Path(scope.device()?), Json(policy)).await
        }
        Resource::GatewayLeaf => {
            scope.global()?;
            let (password, verification_code) =
                verification(encrypted, input.password, input.verification_code)?;
            let policy = api::SetPolicy {
                enabled: input.enabled,
                interval_secs: input.interval_seconds,
                version: input.expected_version,
                password,
                verification_code,
            };
            api::policy(
                state,
                available(gateway)?,
                authorization,
                headers,
                CredentialJson(policy),
            )
            .await
        }
        _ => {
            rotation_account(&state, &headers).await?;
            Err(ApiError(
                StatusCode::CONFLICT,
                "该资源的自动策略由部署配置管理",
            ))
        }
    }
}

fn verification(
    encrypted: bool,
    password: Option<Password>,
    code: Option<String>,
) -> Result<(Password, String), ApiError> {
    if !encrypted {
        return Err(invalid());
    }
    password.zip(code).ok_or(ApiError(
        StatusCode::BAD_REQUEST,
        "须提供当前密码和独立验证码",
    ))
}

fn available<T>(extension: Option<Extension<T>>) -> Result<Extension<T>, ApiError> {
    extension.ok_or(ApiError(StatusCode::CONFLICT, "当前部署未启用该轮换能力"))
}

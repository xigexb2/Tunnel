//! 查询轮换操作时按所属资源校验权限并返回真实生效代次。

use super::{Resource, Scope, available};
use crate::gateway_rotation::{
    GatewayRotation, MaterialRotation, api, authorization::rotation_account,
};
use crate::{Api, ApiError, accounts::auth, device_rotation, failure};
use axum::{
    Extension, Json,
    extract::{Path, Query, State as AppState},
    http::{HeaderMap, StatusCode},
};
use serde_json::{Value, json};
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use uuid::Uuid;

pub(super) async fn inspect(
    state: AppState<Arc<State>>,
    gateway: Option<Extension<Arc<GatewayRotation>>>,
    materials: Option<Extension<Arc<MaterialRotation>>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(scope): Query<Scope>,
) -> Api {
    let (detail, generation) = match scope.resource {
        Resource::Device => {
            let account = auth(&state, &headers, Permission::Read).await?;
            let device = scope.device()?.to_string();
            let (operation, active) = state
                .db
                .device_rotation_operation(&account.username, &device, &id.to_string())
                .await
                .map_err(device_rotation::error)?;
            (json!(operation), active.map(|value| value.to_string()))
        }
        Resource::GatewayLeaf => {
            scope.global()?;
            rotation_account(&state, &headers).await?;
            let operation = api::load_operation(&state, &id.to_string()).await?;
            let Extension(gateway) = available(gateway)?;
            let active = &gateway.active.read().await.certificate;
            (
                api::operation_view(&operation, active),
                Some(active.generation.clone()),
            )
        }
        _ => {
            scope.global()?;
            rotation_account(&state, &headers).await?;
            let operation = find_material(&state, scope.resource, id).await?;
            let active =
                materials.and_then(|material| material.active_generation(&operation.resource));
            let mut detail = json!(operation);
            detail["can_cancel"] = json!(operation.status == "queued");
            detail["can_retry"] = json!(
                matches!(operation.status.as_str(), "failed" | "cancelled")
                    && active.as_deref() == Some(operation.expected_generation.as_str())
            );
            (detail, active)
        }
    };
    Ok(Json(operation_view(&scope, &detail, generation)))
}

pub(super) async fn find_material(
    state: &State,
    resource: Resource,
    id: Uuid,
) -> Result<tunnel_storage::material_rotation::Operation, ApiError> {
    state
        .db
        .material_rotation(&id.to_string())
        .await
        .map_err(failure)?
        .filter(|operation| operation.resource == resource.name())
        .ok_or(ApiError(StatusCode::NOT_FOUND, "轮换操作不存在"))
}

fn operation_view(scope: &Scope, detail: &Value, active_generation: Option<String>) -> Value {
    let source = if detail.get("trigger").is_some() {
        "trigger"
    } else {
        "source"
    };
    let target = if matches!(scope.resource, Resource::GatewayLeaf) {
        "generation"
    } else {
        "target_generation"
    };
    let generation = |field: &str| {
        detail[field]
            .as_str()
            .map(str::to_owned)
            .or_else(|| detail[field].as_i64().map(|value| value.to_string()))
    };
    json!({
        "id": detail["id"], "resource": scope.resource, "device_id": scope.device_id,
        "status": detail["status"], "source": detail[source], "updated_at": detail["updated_at"],
        "expected_generation": generation("expected_generation"), "target_generation": generation(target),
        "active_generation": active_generation,
        "error": detail["error"], "result_code": detail["result_code"],
        "can_cancel": detail["can_cancel"], "can_retry": detail["can_retry"], "detail": detail,
    })
}

//! Endpoint 入口节点登记管理接口。

use crate::{Api, ApiError, ClientIp, accounts::auth, failure, write_guard};
use axum::{
    Extension, Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, patch, post},
};
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::{
    DeviceKeyCipher, EndpointDeletion, EndpointInput,
    configuration_history::{Operation, Phase, ResourceKind},
};
use uuid::Uuid;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/endpoints", get(list).post(create))
        .route("/api/v1/endpoints/{id}", patch(update).delete(remove))
        .route(
            "/api/v1/endpoints/{id}/key",
            post(crate::account_access::device_keys::reveal)
                .put(crate::account_access::device_keys::replace),
        )
        .route("/api/v1/endpoints/{id}/credentials", get(credentials))
        .route("/api/v1/endpoints/{id}/drain", post(drain))
}

/// 返回 Endpoint 身份材料的受控状态，不把私钥或根证书复制到服务端。
///
/// Endpoint 登记表在完成设备身份绑定前不能复用客户端的密钥和证书下载接口，
/// 因此接口只返回材料来源和可用性，避免管理台把不可执行的下载操作伪装成成功。
async fn credentials(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<crate::role_permissions::RolePermissions>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    if !state
        .db
        .endpoint_is_owned(&account.username, &id)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "Endpoint 节点不存在"));
    }
    let managed = state
        .db
        .endpoint_credentials_available(&account.username, &id)
        .await
        .map_err(failure)?;
    let identity = state
        .db
        .device_rotation(&account.username, &id)
        .await
        .map_err(crate::client_registry::rotation::error)?;
    let valid = identity.revocation.is_none()
        && identity
            .expires_at
            .is_some_and(|expiry| expiry > tunnel_pki::now());
    let rotation_allowed = valid
        && crate::role_permissions::authorize(
            &permissions,
            &state,
            &headers,
            "/api/v1/clients/{id}/rotate",
            &axum::http::Method::POST,
        )
        .await
        .is_ok();
    Ok(Json(json!({
        "endpoint_id": id,
        "registration_key": {
            "available": managed,
            "source": if managed { "server_encrypted" } else { "deployment" },
            "managed": managed
        },
        "certificate": {
            "available": valid,
            "generation": identity.generation,
            "expires_at": identity.expires_at,
            "revoked": identity.revocation.is_some(),
            "source": "endpoint_local_data",
            "managed": false
        },
        "root_ca": {
            "available": false,
            "source": "deployment",
            "managed": false
        },
        "download_allowed": false,
        "rotation_allowed": rotation_allowed,
        "reason": if managed { "有权限的账号可在端点密钥页查看和复制登记密钥。设备私钥保留在端点本地。" } else { "Endpoint 登记表缺少设备密钥，请删除后重新注册" }
    })))
}

async fn list(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let nodes = state
        .db
        .endpoint_nodes_for_owner(&account.username)
        .await
        .map_err(failure)?;
    Ok(Json(
        json!({ "endpoints": state.endpoint_runtime_nodes(nodes).await }),
    ))
}

async fn create(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    headers: HeaderMap,
    axum::Extension(ClientIp(client_ip)): axum::Extension<ClientIp>,
    Json(input): Json<EndpointInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let created = state
        .db
        .create_endpoint_node(&cipher, &account.username, input)
        .await
        .map_err(failure)?;
    record_endpoint_configuration(
        &state,
        &account.username,
        &created.node.id,
        "create",
        "saved",
    )
    .await;
    state.history.operation_with_source(
        &account.username,
        &created.node.id,
        "endpoint_created",
        "saved",
        Some(client_ip),
    );
    Ok(Json(json!({
        "endpoint": created.node,
        "registration_key": created.registration_key
    })))
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    axum::Extension(ClientIp(client_ip)): axum::Extension<ClientIp>,
    Json(input): Json<EndpointInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    if !state
        .db
        .endpoint_is_owned(&account.username, &id)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "Endpoint 节点不存在"));
    }
    let Some(row) = state
        .db
        .update_endpoint_node(&account.username, &id, input)
        .await
        .map_err(failure)?
    else {
        return Err(ApiError(StatusCode::NOT_FOUND, "Endpoint 节点不存在"));
    };
    if !row.enabled {
        state.stop_device(&id).await;
    }
    record_endpoint_configuration(&state, &account.username, &id, "update", "saved").await;
    state.history.operation_with_source(
        &account.username,
        &id,
        "endpoint_updated",
        "saved",
        Some(client_ip),
    );
    Ok(Json(json!(row)))
}

async fn remove(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    axum::Extension(ClientIp(client_ip)): axum::Extension<ClientIp>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    match state
        .db
        .delete_endpoint_node(&account.username, &id)
        .await
        .map_err(failure)?
    {
        EndpointDeletion::Deleted => {
            state.stop_device(&id).await;
        }
        EndpointDeletion::NotFound => {
            return Err(ApiError(StatusCode::NOT_FOUND, "Endpoint 节点不存在"));
        }
        EndpointDeletion::InUse => {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "Endpoint 仍被端口组、公网路由或安全组绑定引用，请先解除引用",
            ));
        }
    }
    record_endpoint_configuration(&state, &account.username, &id, "delete", "deleted").await;
    state.history.operation_with_source(
        &account.username,
        &id,
        "endpoint_deleted",
        "deleted",
        Some(client_ip),
    );
    Ok(Json(json!({ "deleted": true })))
}

async fn drain(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    axum::Extension(ClientIp(client_ip)): axum::Extension<ClientIp>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    if !state
        .db
        .endpoint_is_owned(&account.username, &id)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "Endpoint 节点不存在"));
    }
    let Some(row) = state
        .db
        .endpoint_nodes()
        .await
        .map_err(failure)?
        .into_iter()
        .find(|row| row.id == id)
    else {
        return Err(ApiError(StatusCode::NOT_FOUND, "Endpoint 节点不存在"));
    };
    record_endpoint_configuration(&state, &account.username, &id, "drain", "draining").await;
    state.history.operation_with_source(
        &account.username,
        &id,
        "endpoint_draining",
        "draining",
        Some(client_ip),
    );
    Ok(Json(json!({ "id": row.id, "draining": true })))
}

async fn record_endpoint_configuration(
    state: &State,
    owner: &str,
    endpoint: &str,
    action: &'static str,
    result: &'static str,
) {
    let operation_id = Uuid::new_v4().to_string();
    let operation = Operation {
        id: &operation_id,
        owner,
        kind: ResourceKind::Endpoint,
        resource: endpoint,
        device: "",
        action,
        revision: 1,
    };
    if let Err(error) = state
        .db
        .record_configuration_event(&operation, Phase::Persisted, "", result)
        .await
    {
        tracing::warn!(runtime_event = "endpoint.configuration_history_failed", endpoint = %endpoint, %error, "Endpoint 配置记录写入失败");
    }
}

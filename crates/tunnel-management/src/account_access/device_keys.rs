//! 注册设备及按管理会话读取完整设备 key。

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode, header},
};
use serde::Deserialize;
use serde_json::json;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::DeviceKeyCipher;
use uuid::Uuid;

use crate::{
    Api, ApiError,
    accounts::{auth, session_account},
    failure, write_guard,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeviceInput {
    label: String,
    role: String,
}

pub(crate) async fn create(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    headers: HeaderMap,
    Json(input): Json<DeviceInput>,
) -> Api {
    write_guard(&headers)?;
    let owner = auth(&state, &headers, Permission::Configure).await?;
    let (id, _) = state
        .db
        .create_device(&cipher, &owner.username, &input.label, &input.role)
        .await
        .map_err(failure)?;
    Ok(Json(json!({"id": id})))
}

pub(crate) async fn reveal(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    headers: HeaderMap,
    Path(device): Path<Uuid>,
) -> Api {
    write_guard(&headers)?;
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(ApiError(StatusCode::FORBIDDEN, "查看设备 key 需要管理会话"));
    }
    let actor = session_account(&state, &headers).await?;
    let owner = auth(&state, &headers, Permission::Configure).await?;
    let key = state
        .db
        .reveal_device_key(&cipher, &owner.username, &actor.username, device)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "设备不存在"))?;
    Ok(Json(json!({"device_key": key})))
}

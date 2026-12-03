//! 添加客户端并签发证书，按管理会话读取客户端密钥。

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
pub(crate) struct ClientInput {
    label: String,
}

pub(crate) async fn create(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    headers: HeaderMap,
    Json(input): Json<ClientInput>,
) -> Api {
    write_guard(&headers)?;
    let owner = auth(&state, &headers, Permission::Configure).await?;
    let (id, _) = state
        .db
        .create_client_with_certificate(&cipher, &state.issuer, &owner.username, &input.label)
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
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "查看客户端密钥需要登录管理后台",
        ));
    }
    let actor = session_account(&state, &headers).await?;
    let owner = auth(&state, &headers, Permission::Configure).await?;
    let key = state
        .db
        .reveal_client_key(&cipher, &owner.username, &actor.username, device)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "客户端不存在"))?;
    Ok(Json(json!({"client_key": key})))
}

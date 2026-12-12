//! 设备扩展配置由拥有设备的账号管理。

use crate::{Api, ApiError, accounts::auth, failure, write_guard};
use axum::{
    Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_protocol::device_extensions::{Profile, VirtualNetwork};
use tunnel_session::State;
use tunnel_storage::device_extensions::ExtensionUpdate;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    expected_revision: String,
    profile: Profile,
}

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new().route(
        "/api/v1/clients/{id}/runtime-extensions",
        get(read).put(write),
    )
}

async fn read(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    require_owned(&state, &account.username, &id).await?;
    let session = state
        .controls
        .lock()
        .await
        .get(&id)
        .filter(|control| control.managed && !control.commands.is_closed())
        .map(|control| control.generation);
    let extensions = state
        .db
        .owned_device_extensions(&account.username, &id, session)
        .await
        .map_err(failure)?;
    Ok(Json(json!(extensions)))
}

async fn write(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Update>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    require_owned(&state, &account.username, &id).await?;
    input.profile.validate().map_err(failure)?;
    let revision = input
        .expected_revision
        .parse::<i64>()
        .ok()
        .filter(|revision| *revision >= 0)
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "设备扩展版本无效"))?;
    for endpoint in &input.profile.virtual_networks {
        if let VirtualNetwork::Visitor { path, .. } = endpoint {
            let authorized = state
                .db
                .find_mapping(path, &id, "stcp", tunnel_pki::now())
                .await
                .map_err(failure)?
                .is_some_and(|(_, owner, _)| owner == account.username);
            if !authorized {
                return Err(ApiError(
                    StatusCode::BAD_REQUEST,
                    "虚拟网络需要当前设备已授权的 STCP 映射",
                ));
            }
        }
    }
    let update = state
        .db
        .set_device_extensions(&account.username, &id, revision, input.profile)
        .await
        .map_err(failure)?;
    match update {
        ExtensionUpdate::Saved(result) => {
            state
                .history
                .operation(&account.username, &id, "device_extensions_saved", "success");
            Ok(Json(json!(result)))
        }
        ExtensionUpdate::Conflict => Err(ApiError(StatusCode::CONFLICT, "设备扩展已有新版本")),
        ExtensionUpdate::Missing => Err(ApiError(StatusCode::NOT_FOUND, "设备不存在")),
    }
}

async fn require_owned(state: &State, owner: &str, id: &str) -> Result<(), ApiError> {
    if !state
        .db
        .owns_native_client(owner, id)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "设备不存在"));
    }
    Ok(())
}

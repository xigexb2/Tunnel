//! 读取当前账号所拥有 FRP 客户端已注册的代理。
//!
//! author: xigexb
//! data: 2026-12-12T13:36:02+08:00
//! since: 0.0.2

use crate::{Api, ApiError, accounts::auth, failure};
use axum::{
    Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::ClientType;

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new().route("/api/v1/clients/{id}/frp-proxies", get(read))
}

async fn read(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    if !state
        .db
        .owns_client(&account.username, &id)
        .await
        .map_err(failure)?
        || state.db.client_type(&id).await.map_err(failure)? != Some(ClientType::Frp)
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "FRP 客户端不存在"));
    }
    Ok(Json(json!({ "items": state.frp_proxies.snapshot(&id) })))
}

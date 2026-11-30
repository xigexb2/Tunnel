//! 私有映射的授权密钥轮换由映射写锁和会话撤销协调。

mod grants;

use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Json, Router,
    extract::State as AppState,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/private-access/rotate", post(rotate))
        .merge(grants::router())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    path: String,
}

async fn rotate(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(target): Json<Target>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    tunnel_protocol::validate_path(&target.path).map_err(failure)?;
    let _guard = state.mapping_gate.write().await;
    let owner = &account.username;
    let access_key = state
        .db
        .rotate_private_access(owner, &target.path)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "私有映射不存在"))?;
    state.stop_route(owner, &target.path).await;
    state
        .history
        .operation(owner, &target.path, "rotate_private", "success");
    Ok(Json(json!({ "access_key": access_key })))
}

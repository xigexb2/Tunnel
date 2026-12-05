//! 私有映射的授权密钥轮换由映射写锁和会话撤销协调。

mod grants;

use crate::{
    Api, ApiError, auth, failure,
    role_permissions::{self, RolePermissions},
    write_guard,
};
use axum::{
    Extension, Json, Router,
    extract::State as AppState,
    http::{HeaderMap, Method, StatusCode},
    routing::post,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tokio::sync::OwnedRwLockWriteGuard;
use tunnel_authorization::Permission;
use tunnel_session::State;

const ROTATE: &str = "/api/v1/private-access/rotate";

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route(ROTATE, post(rotate))
        .merge(grants::router())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    path: String,
}

async fn rotate(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
    Json(target): Json<Target>,
) -> Api {
    write_guard(&headers)?;
    tunnel_protocol::validate_path(&target.path).map_err(failure)?;
    let (guard, owner) = lock_change(&state, &permissions, &headers, ROTATE, &Method::POST).await?;
    let access_key = tokio::spawn(async move {
        let _guard = guard;
        let access_key = state
            .db
            .rotate_private_access(&owner, &target.path)
            .await
            .map_err(failure)?
            .ok_or(ApiError(StatusCode::NOT_FOUND, "私有映射不存在"))?;
        state.stop_route(&owner, &target.path).await;
        state
            .history
            .operation(&owner, &target.path, "rotate_private", "success");
        Ok::<_, ApiError>(access_key)
    })
    .await
    .map_err(failure)??;
    Ok(Json(json!({ "access_key": access_key })))
}

/// 在映射写锁内按当前的角色、项目成员或服务凭据重新授权。
async fn lock_change(
    state: &State,
    permissions: &RolePermissions,
    headers: &HeaderMap,
    route: &str,
    method: &Method,
) -> Result<(OwnedRwLockWriteGuard<()>, String), ApiError> {
    let guard = Arc::clone(&state.mapping_gate).write_owned().await;
    role_permissions::authorize(permissions, state, headers, route, method).await?;
    let account = auth(state, headers, Permission::Configure).await?;
    Ok((guard, account.username))
}

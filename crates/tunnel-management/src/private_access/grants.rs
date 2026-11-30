//! 管理临时私有访问窗口，并在持久变更后切断相应设备的存量访问

use crate::{Api, ApiError, accounts::auth, failure, write_guard};
use axum::{
    Json, Router,
    extract::{Query, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::{GrantTarget, PrivateGrantInput};

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/private-access/grants", get(list).put(save))
        .route("/api/v1/private-access/grants/revoke", post(revoke))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filter {
    path: String,
}

async fn list(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Query(filter): Query<Filter>,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let now = tunnel_pki::now();
    let grants = state
        .db
        .private_grants(&account.username, &filter.path)
        .await
        .map_err(failure)?;
    let grants: Vec<Value> = grants
        .into_iter()
        .map(|grant| {
            json!({
                "device": grant.device,
                "starts_at": grant.starts_at,
                "expires_at": grant.expires_at,
                "status": grant.status(now),
            })
        })
        .collect();
    Ok(Json(json!(grants)))
}

async fn save(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<PrivateGrantInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let _guard = state.mapping_gate.write().await;
    let owner = &account.username;
    if !state
        .db
        .save_private_grant(owner, &input, tunnel_pki::now())
        .await
        .map_err(failure)?
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "私有映射或访问设备不可用"));
    }
    stop_access(&state, owner, &input.target, "save_private_grant").await;
    Ok(Json(json!({"updated": true})))
}

async fn revoke(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(target): Json<GrantTarget>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let _guard = state.mapping_gate.write().await;
    let owner = &account.username;
    if !state
        .db
        .revoke_private_grant(owner, &target)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "未找到可撤销的私有访问授权",
        ));
    }
    stop_access(&state, owner, &target, "revoke_private_grant").await;
    Ok(Json(json!({"updated": true})))
}

async fn stop_access(state: &State, owner: &str, target: &GrantTarget, action: &'static str) {
    state
        .stop_visitor_route(owner, &target.path, &target.device)
        .await;
    state
        .history
        .operation(owner, &target.path, action, "success");
}

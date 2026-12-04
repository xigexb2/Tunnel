//! 管理当前登录账号的穿透目的地址及服务端口

use crate::{ApiError, accounts, failure, write_guard};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State as AppState},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::{State, history::now_ms};
use tunnel_storage::target_presets::TargetPresets;

type PresetsResponse = Result<Json<TargetPresets>, ApiError>;

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/target-presets", get(read).put(save))
        .layer(DefaultBodyLimit::max(256 * 1024))
}

async fn read(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> PresetsResponse {
    let account = accounts::session_account(&state, &headers).await?;
    let account = accounts::check_permission(account, Permission::Read)?;
    let presets = state
        .db
        .target_presets(&account.username)
        .await
        .map_err(failure)?;
    Ok(Json(presets))
}

async fn save(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<TargetPresets>,
) -> PresetsResponse {
    write_guard(&headers)?;
    let account = accounts::session_account(&state, &headers).await?;
    let account = accounts::check_permission(account, Permission::Configure)?;
    let input = input
        .normalize()
        .map_err(|reason| ApiError(StatusCode::BAD_REQUEST, reason))?;
    state
        .db
        .save_target_presets(&account.username, input, now_ms())
        .await
        .map_err(failure)?
        .map(Json)
        .ok_or(ApiError(
            StatusCode::CONFLICT,
            "常用目标已更新，请刷新后重试",
        ))
}

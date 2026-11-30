//! 回环管理入口的共享认证、路由和进程控制

use super::{Supervisor, local_auth::digest, provider_mappings, provider_targets, visitor_writes};
use crate::config;
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::watch;

pub(super) type ApiError = (StatusCode, Json<Value>);
pub(super) type Api = Result<Json<Value>, ApiError>;

#[derive(Clone)]
pub(super) struct ApiState {
    pub(super) supervisor: Arc<Supervisor>,
    token_digest: [u8; 32],
    shutdown: watch::Sender<bool>,
}

pub(super) fn router(
    supervisor: Arc<Supervisor>,
    token_digest: [u8; 32],
    shutdown: watch::Sender<bool>,
) -> Router {
    Router::new()
        .route("/api/v1/config/reload", post(reload))
        .route("/api/v1/status", get(status))
        .merge(visitor_writes::router())
        .merge(provider_targets::router())
        .merge(provider_mappings::router())
        .route("/api/v1/stop", post(stop))
        .with_state(ApiState {
            supervisor,
            token_digest,
            shutdown,
        })
}

async fn reload(State(state): State<ApiState>, headers: HeaderMap) -> Api {
    authenticate(&state, &headers)?;
    let _reload = state.supervisor.reload_gate.try_lock().map_err(|_| {
        (
            StatusCode::CONFLICT,
            Json(json!({ "error": "客户端正在重新读取配置，请稍后重试" })),
        )
    })?;
    let candidate = config::read_with_admin_token(
        &state.supervisor.file,
        state.supervisor.admin_token_file.as_deref(),
    )
    .await
    .map_err(bad_config)?;
    let revision = state
        .supervisor
        .apply(candidate, None)
        .await
        .map_err(bad_config)?;
    Ok(Json(json!({ "revision": revision })))
}

async fn status(State(state): State<ApiState>, headers: HeaderMap) -> Api {
    authenticate(&state, &headers)?;
    Ok(Json(state.supervisor.summary().await))
}

async fn stop(State(state): State<ApiState>, headers: HeaderMap) -> Api {
    authenticate(&state, &headers)?;
    state.shutdown.send_replace(true);
    Ok(Json(json!({ "stopping": true })))
}

pub(super) fn bad_config(error: anyhow::Error) -> (StatusCode, Json<Value>) {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": error.to_string() })),
    )
}

pub(super) fn authenticate(
    state: &ApiState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<Value>)> {
    let authorized = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|token| bool::from(digest(token).ct_eq(&state.token_digest)));
    if authorized {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "客户端管理令牌无效" })),
        ))
    }
}

//! 已终止 HTTP/HTTPS 入口的 WAF 全局策略管理接口。

use crate::{Api, ApiError, auth, write_guard};
use axum::{
    Json, Router,
    extract::State as AppState,
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_waf::{Engine, Limits, WafMode};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    mode: WafMode,
    limits: Limits,
    seclang: String,
}

pub(super) fn router() -> Router<Arc<State>> {
    Router::new().route("/api/v1/waf/policy", get(read).put(update))
}

async fn read(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let _account = auth(&state, &headers, Permission::Read).await?;
    let policy = state.waf.read().await.clone();
    let worker = state.waf_worker.read().await.is_some();
    Ok(Json(json!(policy.as_ref().map_or_else(
        || json!({"enabled":worker,"worker":worker}),
        |engine| json!({"enabled":true,"worker":worker,"mode":engine.mode(),"limits":engine.limits(),"seclang":engine.seclang()})
    ))))
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<Input>,
) -> Api {
    write_guard(&headers)?;
    let _account = auth(&state, &headers, Permission::Configure).await?;
    let mode = input.mode;
    let limits = input.limits.clone();
    let seclang = input.seclang.clone();
    let engine = Engine::new(mode, limits.clone(), seclang.clone())
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "WAF 策略无效"))?;
    if let Some(worker) = state.waf_worker.read().await.clone()
        && let Err(error) = worker.reload(mode, limits, seclang).await
    {
        worker.mark_stale();
        if !worker.fail_open() {
            tracing::error!(%error, "WAF worker 重新加载策略失败");
            return Err(ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "WAF worker 不可用，策略未更新",
            ));
        }
        worker
            .set_desired_policy(mode, input.limits.clone(), input.seclang.clone())
            .await;
        tracing::warn!(%error, "WAF worker 重新加载策略失败，继续使用本地引擎");
    }
    *state.waf.write().await = Some(Arc::new(engine));
    state
        .history
        .operation("system", "/waf/policy", "waf_policy_saved", "success");
    Ok(Json(json!({"enabled":true})))
}

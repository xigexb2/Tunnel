//! 已终止 HTTP/HTTPS 入口的 WAF 全局策略管理接口。

use crate::{Api, ApiError, auth, write_guard};
use anyhow::Context;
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
use tunnel_waf::{Engine, Limits, WafMode, WafPolicy};

const WAF_RUNTIME_NAMESPACE: &str = "tunnel_waf";
const WAF_POLICY_RUNTIME_KEY: &str = "policy";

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
    Ok(Json(json!(policy.as_ref().map_or_else(
        || json!({"enabled":false}),
        |engine| json!({"enabled":true,"mode":engine.mode(),"limits":engine.limits(),"seclang":engine.seclang()})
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
    let engine = match state.waf_data_dir.as_deref() {
        Some(data_dir) => {
            Engine::new_with_data_dir(mode, limits.clone(), seclang.clone(), data_dir)
        }
        None => Engine::new(mode, limits.clone(), seclang.clone()),
    }
    .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "WAF 策略无效"))?;
    let policy = WafPolicy {
        mode,
        limits,
        seclang,
    };
    let encoded = serde_json::to_vec(&policy).map_err(|error| {
        tracing::error!(%error, "WAF 策略编码失败");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "WAF 策略持久化失败")
    })?;
    // 持有同一把写锁串行化数据库和内存替换，避免并发更新后内存与数据库代次不一致。
    let mut current = state.waf.write().await;
    state
        .db
        .set_runtime_value(WAF_RUNTIME_NAMESPACE, WAF_POLICY_RUNTIME_KEY, &encoded)
        .await
        .map_err(|error| {
            tracing::error!(%error, "WAF 策略写入运行状态失败");
            ApiError(StatusCode::INTERNAL_SERVER_ERROR, "WAF 策略持久化失败")
        })?;
    *current = Some(Arc::new(engine));
    state
        .history
        .operation("system", "/waf/policy", "waf_policy_saved", "success");
    Ok(Json(json!({"enabled":true})))
}

/// 从运行状态恢复已保存的 WAF 策略。
///
/// 策略损坏或重新编译失败会阻止服务启动，避免服务在策略丢失时静默降级为无 WAF。
pub async fn restore_waf_policy(state: &Arc<State>) -> anyhow::Result<()> {
    let Some(encoded) = state
        .db
        .runtime_value(WAF_RUNTIME_NAMESPACE, WAF_POLICY_RUNTIME_KEY)
        .await?
    else {
        return Ok(());
    };
    let policy: WafPolicy = serde_json::from_slice(&encoded).context("解析持久化 WAF 策略失败")?;
    let engine = match state.waf_data_dir.as_deref() {
        Some(data_dir) => Engine::new_with_data_dir(
            policy.mode,
            policy.limits.clone(),
            policy.seclang.clone(),
            data_dir,
        ),
        None => Engine::new(policy.mode, policy.limits.clone(), policy.seclang.clone()),
    }
    .context("重新编译持久化 WAF 策略失败")?;
    *state.waf.write().await = Some(Arc::new(engine));
    Ok(())
}

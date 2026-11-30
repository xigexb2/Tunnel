//! 批量启停复用单映射流程，每项独立按期望版本执行和返回结果。

use super::activation::{DisableMode, Toggle, apply_toggle};
use crate::{Api, ApiError, auth, write_guard};
use axum::{
    Extension, Json,
    extract::State as AppState,
    http::{HeaderMap, StatusCode},
};
use futures_util::future::join_all;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::HashSet, sync::Arc};
use tunnel_authorization::Permission;
use tunnel_gateway::{NativeIngress, ServerHooks};
use tunnel_session::State;

pub(crate) const MAX_BATCH: usize = 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Batch {
    enabled: bool,
    disable_mode: Option<DisableMode>,
    drain_seconds: Option<u16>,
    mappings: Vec<Item>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    path: String,
    expected_revision: String,
}

pub(super) async fn apply(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    headers: HeaderMap,
    Json(input): Json<Batch>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    if input.mappings.is_empty() || input.mappings.len() > MAX_BATCH {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "批量启停每次须选择 1 至 20 条映射",
        ));
    }
    let mut paths = HashSet::with_capacity(input.mappings.len());
    if input
        .mappings
        .iter()
        .any(|item| !paths.insert(item.path.as_str()))
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "批量请求包含重复映射"));
    }

    let jobs = input.mappings.into_iter().map(|item| {
        let toggle = Toggle {
            enabled: input.enabled,
            disable_mode: input.disable_mode,
            drain_seconds: input.drain_seconds,
            expected_revision: Some(item.expected_revision),
        };
        let (state, native, hooks) = (&state, &native, &hooks);
        let owner = &account.username;
        async move {
            let result = match tunnel_protocol::validate_path(&item.path) {
                Ok(()) => apply_toggle(state, native, hooks, owner, &item.path, toggle).await,
                Err(_) => Err(ApiError(StatusCode::BAD_REQUEST, "映射路径无效")),
            };
            item_result(item.path, result)
        }
    });
    // 注册钩子可以并行等待，单项持久化和运行切换仍受映射写锁保护。
    Ok(Json(json!({ "items": join_all(jobs).await })))
}

fn item_result(path: String, result: Api) -> Value {
    match result {
        Ok(Json(result)) => {
            if result["listening"].as_bool() == Some(false) {
                return json!({
                    "path": path,
                    "status": "failed",
                    "operation_id": result["operation_id"],
                    "error": "映射已配置，网关未建立监听"
                });
            }
            let pending = matches!(
                result.get("config_state").and_then(Value::as_str),
                Some("pending" | "committed")
            );
            json!({
                "path": path,
                "status": if pending { "pending" } else { "applied" },
                "operation_id": result["operation_id"],
                "drain_until": result["drain_until"]
            })
        }
        Err(ApiError(status, error)) => json!({
            "path": path,
            "status": "failed",
            "status_code": status.as_u16(),
            "error": error
        }),
    }
}

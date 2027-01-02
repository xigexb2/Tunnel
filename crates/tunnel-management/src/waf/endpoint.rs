//! Endpoint 单节点 WAF 开关，沿用客户端开关的并发确认语义。

use super::{Api, ApiError, AppState, Arc, HeaderMap, Json, Permission, State, StatusCode};
use super::{auth, current_catalog, failure, json, require_admin, save_catalog, write_guard};
use axum::extract::Path;
use serde::Deserialize;
use tunnel_waf::WafCatalog;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Input {
    enabled: bool,
    expected_enabled: bool,
}

async fn ensure_endpoint(state: &State, id: &str) -> Result<(), ApiError> {
    if state
        .db
        .endpoint_nodes()
        .await
        .map_err(failure)?
        .iter()
        .all(|endpoint| endpoint.id != id)
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "Endpoint 节点不存在"));
    }
    Ok(())
}

fn enabled(catalog: &WafCatalog, id: &str) -> bool {
    catalog.endpoints.get(id).copied().unwrap_or(false)
}

pub(super) async fn read(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    let actor = auth(&state, &headers, Permission::Read).await?;
    require_admin(&actor)?;
    ensure_endpoint(&state, &id).await?;
    let catalog = state
        .waf_catalog
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Ok(Json(json!({"enabled": enabled(&catalog, &id)})))
}

pub(super) async fn update(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Input>,
) -> Api {
    write_guard(&headers)?;
    let actor = auth(&state, &headers, Permission::Configure).await?;
    require_admin(&actor)?;
    let _guard = state.waf_update_gate.lock().await;
    ensure_endpoint(&state, &id).await?;
    let mut catalog = current_catalog(&state);
    let current = enabled(&catalog, &id);
    if current != input.expected_enabled {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "Endpoint WAF 设置已发生变化，请重新确认",
        ));
    }
    if current != input.enabled {
        catalog.endpoints.insert(id.clone(), input.enabled);
        let action = if input.enabled {
            "endpoint_waf_enabled"
        } else {
            "endpoint_waf_disabled"
        };
        save_catalog(&state, &actor.username, catalog, &id, action).await?;
    }
    Ok(Json(json!({"enabled": input.enabled})))
}

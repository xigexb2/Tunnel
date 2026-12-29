//! 单个客户端的 WAF 开关与规则库共用一把写锁，不接受其他作用域的配置。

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

async fn ensure_client(state: &State, id: &str) -> Result<(), ApiError> {
    if id == tunnel_storage::SERVER_PROVIDER
        || state.db.client_type(id).await.map_err(failure)?.is_none()
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "客户端不存在"));
    }
    Ok(())
}

fn enabled(catalog: &WafCatalog, id: &str) -> bool {
    catalog
        .clients
        .get(id)
        .copied()
        .unwrap_or(catalog.legacy_route_fallback && catalog.enabled)
}

pub(super) async fn read(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api {
    let actor = auth(&state, &headers, Permission::Read).await?;
    require_admin(&actor)?;
    ensure_client(&state, &id).await?;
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
    ensure_client(&state, &id).await?;
    let mut catalog = current_catalog(&state);
    let current = enabled(&catalog, &id);
    if current != input.expected_enabled {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "客户端 WAF 设置已发生变化，请重新确认",
        ));
    }
    if current != input.enabled {
        catalog.clients.insert(id.clone(), input.enabled);
        let action = if input.enabled {
            "client_waf_enabled"
        } else {
            "client_waf_disabled"
        };
        save_catalog(&state, &actor.username, catalog, &id, action).await?;
    }
    Ok(Json(json!({"enabled": input.enabled})))
}

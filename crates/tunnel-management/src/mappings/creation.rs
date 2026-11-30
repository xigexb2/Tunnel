//! 新映射先保存配置和归属，提供端确认后才发布。

use super::{
    AppState, Arc, Extension, HeaderMap, Json, Mapping, NativeIngress, Permission, ServerHooks,
    State, auth, failure, lifecycle, pool_denied, prepare_registration_hook, relay, reserve, store,
    validate_port_choice, view, write_guard,
};
use crate::{Api, ApiError};
use axum::http::StatusCode;
use serde_json::json;

pub(crate) async fn create_mapping(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    headers: HeaderMap,
    Json(mut row): Json<Mapping>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let owner = &account.username;
    store::validate_mapping(&row).map_err(failure)?;
    if !row.enabled {
        relay::validate(
            &state,
            owner,
            row.relay_protocol,
            row.relay_compression,
            std::iter::once(row.provider.as_str()),
        )
        .await?;
    }
    prepare_registration_hook(&hooks, &state, owner, &mut row).await?;
    let _guard = state.mapping_gate.write().await;
    if let Some(current) = state.db.mapping(owner, &row.path).await.map_err(failure)? {
        let change = state
            .db
            .mapping_change(owner, &row.path)
            .await
            .map_err(failure)?;
        if let Some(change) = change
            .as_ref()
            .filter(|change| change.desired == row && (change.phase.active() || current == row))
        {
            let mut result = view(
                &state,
                &current,
                native.listening(owner, &row.path).await,
                std::iter::empty(),
            )
            .await;
            lifecycle::merge(&mut result, Some(change));
            return Ok(Json(result));
        }
        return Err(ApiError(StatusCode::CONFLICT, "映射标识已经存在"));
    }
    lifecycle::check_idle(&state, owner, &row.path).await?;
    validate_port_choice(&native, &row)?;
    if !row.enabled
        && row.port.is_some()
        && !state
            .db
            .native_port_permitted(owner, &row)
            .await
            .map_err(failure)?
    {
        return Err(pool_denied());
    }
    let _reservation = reserve(&state, &native, owner, &row).await?;
    let secret = if row.enabled {
        state
            .db
            .create_managed_mapping(owner, &row)
            .await
            .map_err(failure)?
    } else if row.port.is_some() {
        state
            .db
            .create_native_mapping(owner, &row)
            .await
            .map_err(failure)?;
        None
    } else {
        store::create_mapping(&state.db, owner, &row)
            .await
            .map_err(failure)?
    };
    // 首次开放同样等待提供端回执，响应中的启用状态表示当前实际入口。
    let mut current = row;
    current.enabled = false;
    let mut result = view(&state, &current, false, std::iter::empty()).await;
    if let Some(secret) = secret {
        result["access_key"] = json!(secret);
        state
            .history
            .operation(owner, &current.path, "create_private", "success");
    }
    lifecycle::attach(&state, owner, &current.path, &mut result).await?;
    Ok(Json(result))
}

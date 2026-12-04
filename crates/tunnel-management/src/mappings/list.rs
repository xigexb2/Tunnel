//! 列出已保存的映射、实际监听和控制会话状态。

use super::header_values::{redact_desired_mapping_header_values, redact_mapping_header_values};
use super::{
    Api, AppState, Arc, Extension, HeaderMap, Json, NativeIngress, Permission, State, Value, auth,
    failure, lifecycle, view,
};
use crate::role_permissions::{RolePermissions, can_edit_config};
use axum::http::Method;
use std::collections::HashMap;
use tunnel_storage::Account;

pub(crate) async fn mappings(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
) -> Api {
    let _guard = state.mapping_gate.read().await;
    let account = auth(&state, &headers, Permission::Read).await?;
    let may_read = can_read_header_values(&permissions, &state, &headers, &account).await?;
    list_for_account(&state, &native, &account.username, may_read).await
}

pub(crate) async fn can_read_header_values(
    permissions: &RolePermissions,
    state: &State,
    headers: &HeaderMap,
    account: &Account,
) -> Result<bool, crate::ApiError> {
    can_edit_config(
        permissions,
        state,
        headers,
        account,
        "/api/v1/mappings/{*path}",
        &Method::PUT,
    )
    .await
}

pub(crate) async fn list_for_account(
    state: &State,
    native: &NativeIngress,
    owner: &str,
    may_read: bool,
) -> Api {
    let (mut rows, ports, changes, extra_providers) = tokio::try_join!(
        state.db.mappings(owner),
        state.db.native_mappings(owner),
        state.db.mapping_changes(owner),
        state.db.native_mapping_providers(owner),
    )
    .map_err(failure)?;
    rows.extend(ports);
    let changes: HashMap<_, _> = changes
        .iter()
        .map(|change| (change.desired.path.as_str(), change))
        .collect();
    rows.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    let mut response = Vec::with_capacity(rows.len());
    for row in rows {
        let listening = row.port.is_some() && native.listening(owner, &row.path).await;
        let providers = extra_providers
            .get(&row.path)
            .into_iter()
            .flatten()
            .map(String::as_str);
        let mut item = view(state, &row, listening, providers).await;
        lifecycle::merge(&mut item, changes.get(row.path.as_str()).copied());
        if !may_read {
            redact_mapping_header_values(&mut item);
            redact_desired_mapping_header_values(&mut item);
        }
        if !row.enabled {
            item["drain_until"] = serde_json::json!(state.drain_until(owner, &row.path).await);
        }
        response.push(item);
    }
    Ok(Json(Value::Array(response)))
}

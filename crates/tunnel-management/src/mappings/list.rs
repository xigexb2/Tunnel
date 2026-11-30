//! 列出已保存的映射、实际监听和控制会话状态。

use super::{
    Api, AppState, Arc, Extension, HeaderMap, Json, NativeIngress, Permission, State, Value, auth,
    failure, lifecycle, view,
};
use std::collections::HashMap;

pub(crate) async fn mappings(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    let (mut rows, ports, changes, extra_providers) = tokio::try_join!(
        state.db.mappings(&account.username),
        state.db.native_mappings(&account.username),
        state.db.mapping_changes(&account.username),
        state.db.native_mapping_providers(&account.username),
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
        let listening = row.port.is_some() && native.listening(&account.username, &row.path).await;
        let providers = extra_providers
            .get(&row.path)
            .into_iter()
            .flatten()
            .map(String::as_str);
        let mut item = view(&state, &row, listening, providers).await;
        lifecycle::merge(&mut item, changes.get(row.path.as_str()).copied());
        if !row.enabled {
            item["drain_until"] =
                serde_json::json!(state.drain_until(&account.username, &row.path).await);
        }
        response.push(item);
    }
    Ok(Json(Value::Array(response)))
}

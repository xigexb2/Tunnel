//! 列出已保存的映射、实际监听和控制会话状态。

use super::{
    Api, AppState, Arc, Extension, HeaderMap, Json, NativeIngress, Permission, State, Value, auth,
    failure, lifecycle, ownership, view,
};
use std::collections::HashMap;

pub(crate) async fn mappings(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
) -> Api {
    let account = auth(&state, &headers, Permission::Read).await?;
    let _guard = state.mapping_gate.read().await;
    let (mut rows, ports, changes, extra_providers, ownerships) = tokio::try_join!(
        state.db.mappings(&account.username),
        state.db.native_mappings(&account.username),
        state.db.mapping_changes(&account.username),
        state.db.native_mapping_providers(&account.username),
        state.db.mapping_ownerships(&account.username),
    )
    .map_err(failure)?;
    rows.extend(ports);
    let changes: HashMap<_, _> = changes
        .iter()
        .map(|change| (change.desired.path.as_str(), change))
        .collect();
    let ownerships: HashMap<_, _> = ownerships
        .iter()
        .map(|source| (source.path.as_str(), source))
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
        if let (Some(fields), Some(config)) = (
            item.as_object_mut(),
            lifecycle::view(changes.get(row.path.as_str()).copied()).as_object(),
        ) {
            fields.extend(config.clone());
            if let Some(source) =
                ownership::view(ownerships.get(row.path.as_str()).copied()).as_object()
            {
                fields.extend(source.clone());
            }
        }
        response.push(item);
    }
    Ok(Json(Value::Array(response)))
}

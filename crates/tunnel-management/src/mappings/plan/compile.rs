//! 编译映射计划并计算用于并发校验的基线。

use super::{
    ApiError, MAX_MAPPINGS, Mapping, NativeIngress, Plan, State, StatusCode, failure, port_error,
    validation,
};
use std::collections::HashSet;

pub(super) async fn compile(
    state: &State,
    native: &NativeIngress,
    owner: &str,
    mut rows: Vec<Mapping>,
) -> Result<Plan, ApiError> {
    if rows.is_empty() || rows.len() > MAX_MAPPINGS {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "清单必须包含 1 到 64 个映射",
        ));
    }
    rows.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    if rows.windows(2).any(|pair| pair[0].path == pair[1].path) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "清单中存在重复映射标识"));
    }
    let mut sockets = HashSet::new();
    let duplicates: HashSet<_> = rows
        .iter()
        .filter(|row| row.enabled)
        .filter_map(|row| row.port.map(|port| (row.kind.clone(), port)))
        .filter(|socket| !sockets.insert(socket.clone()))
        .collect();
    let bindings = state.db.security_bindings(owner).await.map_err(failure)?;
    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        let group = bindings
            .iter()
            .find(|binding| binding.path == row.path)
            .map(|binding| binding.group_id.as_str());
        let conflict = row.enabled
            && row
                .port
                .is_some_and(|port| duplicates.contains(&(row.kind.clone(), port)));
        entries.push(validation::entry(state, native, owner, row, group, conflict).await?);
    }
    let capacity: Vec<_> = entries
        .iter()
        .filter(|entry| entry.desired.port.is_some() && entry.action != "unchanged")
        .map(|entry| (&entry.desired, entry.backends.clone()))
        .collect();
    let capacity_error = native
        .validate_mapping_batch(owner, &capacity)
        .await
        .err()
        .map(|error| port_error(error).1);
    let revisions: Vec<_> = entries
        .iter()
        .map(|entry| (&entry.desired, &entry.previous, &entry.dependencies))
        .collect();
    let encoded = serde_json::to_vec(&(owner, revisions)).map_err(failure)?;
    Ok(Plan {
        entries,
        baseline: tunnel_pki::fingerprint(&encoded),
        capacity_error,
    })
}

//! 编译映射计划并计算用于并发校验的基线。

use super::{
    ApiError, MAX_MAPPINGS, Mapping, NativeIngress, Plan, State, StatusCode, failure, port_error,
    validation,
};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};

/// 预览按绑定顺序校验每个组的版本，避免只追踪首个安全组。
#[derive(Default)]
pub(super) struct BindingSnapshot {
    pub(super) revisions: Vec<String>,
    pub(super) protected: bool,
    pub(super) missing: bool,
}

async fn security_snapshots(
    state: &State,
    owner: &str,
    rows: &[Mapping],
) -> Result<HashMap<String, BindingSnapshot>, ApiError> {
    let paths: HashSet<_> = rows.iter().map(|row| row.path.as_str()).collect();
    let mut bindings = state.db.security_bindings(owner).await.map_err(failure)?;
    bindings.retain(|binding| paths.contains(binding.path.as_str()));
    let mut snapshots = HashMap::<String, BindingSnapshot>::new();
    if bindings.is_empty() {
        return Ok(snapshots);
    }
    // 共享目录有数量上限，同一组被多条映射引用时只计算一次版本。
    let required: HashSet<_> = bindings.iter().map(|item| item.group_id.as_str()).collect();
    let mut groups = HashMap::new();
    for group in state.db.security_groups(owner).await.map_err(failure)? {
        if required.contains(group.id.as_str()) {
            let revision = group.revision().map_err(failure)?;
            groups.insert(group.id, (group.config.enabled, revision));
        }
    }
    for binding in bindings {
        let snapshot = snapshots.entry(binding.path).or_default();
        if let Some((enabled, revision)) = groups.get(&binding.group_id) {
            snapshot.protected |= *enabled;
            snapshot.revisions.push(revision.clone());
        } else {
            snapshot.missing = true;
        }
    }
    Ok(snapshots)
}

/// 仅为预览基线规范化白名单顺序，避免同一组协议的不同勾选顺序使批量提交失效。
fn baseline_mapping(mapping: &Mapping) -> Cow<'_, Mapping> {
    let mut value = Cow::Borrowed(mapping);
    if !mapping.business_protocols.is_sorted() {
        value.to_mut().business_protocols.sort_unstable();
    }
    value
}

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
    let mut bindings = security_snapshots(state, owner, &rows).await?;
    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        let security = bindings.remove(&row.path).unwrap_or_default();
        let conflict = row.enabled
            && row
                .port
                .is_some_and(|port| duplicates.contains(&(row.kind.clone(), port)));
        entries.push(validation::entry(state, native, owner, row, security, conflict).await?);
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
        .map(|entry| {
            (
                baseline_mapping(&entry.desired),
                entry.previous.as_ref().map(baseline_mapping),
                &entry.dependencies,
            )
        })
        .collect();
    let encoded = serde_json::to_vec(&(owner, revisions)).map_err(failure)?;
    Ok(Plan {
        entries,
        baseline: tunnel_pki::fingerprint(&encoded),
        capacity_error,
    })
}

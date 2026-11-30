//! 预览映射清单的差异，以同一基线一次提交全部变更。

use super::{port_error, prepare_registration_hook, reserve};
use crate::{Api, ApiError, auth, failure, write_guard};
use axum::{
    Extension, Json, Router,
    extract::State as AppState,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use tokio::sync::Semaphore;
use tunnel_authorization::Permission;
use tunnel_gateway::{CloseMapping, NativeIngress, PortChange, ServerHooks};
use tunnel_session::State;
use tunnel_storage::{Mapping, NativeBackend};

mod validation;

const MAX_MAPPINGS: usize = 64;
static APPLIES: Semaphore = Semaphore::const_new(4);

pub(crate) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/mapping-plan/preview", post(preview))
        .route("/api/v1/mapping-plan/apply", post(apply))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewInput {
    mappings: Vec<Mapping>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyInput {
    baseline: String,
    mappings: Vec<Mapping>,
}

#[derive(Serialize)]
struct Entry {
    desired: Mapping,
    previous: Option<Mapping>,
    action: &'static str,
    closes_sessions: bool,
    active_sessions: u64,
    access_may_expand: bool,
    protected: bool,
    capabilities: &'static str,
    errors: Vec<&'static str>,
    #[serde(skip)]
    dependencies: String,
    #[serde(skip)]
    backends: Vec<NativeBackend>,
}

struct Plan {
    entries: Vec<Entry>,
    baseline: String,
    capacity_error: Option<&'static str>,
}

impl Plan {
    fn valid(&self) -> bool {
        self.capacity_error.is_none() && self.entries.iter().all(|item| item.errors.is_empty())
    }

    fn changes(&self) -> impl Iterator<Item = &Entry> {
        self.entries
            .iter()
            .filter(|item| item.action != "unchanged")
    }
}

async fn preview(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    headers: HeaderMap,
    Json(input): Json<PreviewInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let _guard = state.mapping_gate.read().await;
    let plan = compile(&state, &native, &account.username, input.mappings).await?;
    Ok(Json(
        json!({"baseline": plan.baseline, "valid": plan.valid(), "entries": plan.entries,
        "capacity_error": plan.capacity_error}),
    ))
}

async fn apply(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    headers: HeaderMap,
    Json(input): Json<ApplyInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    if input.baseline.len() != 43
        || !input
            .baseline
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_'))
    {
        return Err(ApiError(StatusCode::BAD_REQUEST, "预览基线无效"));
    }
    let slot = APPLIES
        .try_acquire()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "当前应用请求过多"))?;
    tokio::spawn(async move {
        let _slot = slot;
        // 应用一旦进入事务，浏览器退出也不打断持久化与发布的衔接。
        let owner = &account.username;
        let mut labels = HashMap::new();
        if hooks.register_mapping_enabled() {
            let plan = {
                let _guard = state.mapping_gate.read().await;
                compile(&state, &native, owner, input.mappings.clone()).await?
            };
            if !plan.valid() {
                return Err(ApiError(
                    StatusCode::CONFLICT,
                    "映射清单校验未通过，请重新预览详情",
                ));
            }
            for entry in plan.changes().filter(|entry| requires_registration(entry)) {
                let mut row = entry.desired.clone();
                prepare_registration_hook(&hooks, &state, owner, &mut row).await?;
                labels.insert(row.path, row.label);
            }
        }
        publish(&state, &native, owner, input, labels, &hooks).await
    })
    .await
    .map_err(failure)?
}

async fn replay(
    state: &State,
    owner: &str,
    entries: &[Entry],
) -> Result<Option<Vec<serde_json::Value>>, ApiError> {
    let mut results = Vec::with_capacity(entries.len());
    for entry in entries {
        let path = &entry.desired.path;
        if entry.action == "unchanged" {
            results.push(json!({ "path": path, "status": "already_current" }));
            continue;
        }
        let Some(change) = state
            .db
            .mapping_change(owner, path)
            .await
            .map_err(failure)?
            .filter(|change| change.phase.active() && change.desired == entry.desired)
        else {
            return Ok(None);
        };
        results.push(json!({
            "path": path, "status": "pending", "effective": "pending",
            "operation_id": change.version.operation_id,
        }));
    }
    Ok(Some(results))
}

async fn publish(
    state: &Arc<State>,
    native: &NativeIngress,
    owner: &str,
    input: ApplyInput,
    mut labels: HashMap<String, String>,
    hooks: &ServerHooks,
) -> Api {
    let guard = state.mapping_gate.write().await;
    let mut plan = compile(state, native, owner, input.mappings).await?;
    for entry in plan
        .entries
        .iter_mut()
        .filter(|entry| entry.action != "unchanged")
    {
        if let Some(label) = labels.remove(&entry.desired.path) {
            entry.desired.label = label;
            if entry.previous.as_ref() == Some(&entry.desired) {
                entry.action = "unchanged";
            }
        } else if hooks.register_mapping_enabled() && requires_registration(entry) {
            return Err(ApiError(StatusCode::CONFLICT, "映射配置已变化，请重新预览"));
        }
    }
    if plan.changes().next().is_none() {
        return Ok(Json(
            json!({"entries": plan.entries.iter().map(|entry| json!({
            "path": entry.desired.path, "status": "already_current",
        })).collect::<Vec<_>>()}),
        ));
    }
    if plan.baseline != input.baseline {
        if let Some(results) = replay(state, owner, &plan.entries).await? {
            return Ok(Json(json!({ "entries": results })));
        }
        return Err(ApiError(StatusCode::CONFLICT, "预览基线已变化，请重新预览"));
    }
    if !plan.valid() {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "映射清单校验未通过，请重新预览详情",
        ));
    }
    let mut prepared = Vec::<(&Entry, PortChange)>::new();
    for entry in plan.changes() {
        super::lifecycle::check_idle(state, owner, &entry.desired.path).await?;
        let change = reserve(state, native, owner, &entry.desired).await?;
        prepared.push((entry, change));
    }
    let changes: Vec<_> = prepared
        .iter()
        .map(|(entry, _)| (entry.previous.as_ref(), &entry.desired))
        .collect();
    let keys = state
        .db
        .apply_mapping_plan(owner, &changes)
        .await
        .map_err(failure)?;
    for (entry, change) in prepared {
        let row = &entry.desired;
        if row.enabled {
            continue;
        }
        if entry.closes_sessions {
            state.stop_route(owner, &row.path).await;
        }
        if row.port.is_some() {
            native.publish(state, owner, row.clone(), change).await;
        }
        state
            .history
            .operation(owner, &row.path, "mapping_plan_apply", "success");
    }
    let mut results = Vec::with_capacity(plan.entries.len());
    let mut closed = Vec::new();
    for entry in &plan.entries {
        let row = &entry.desired;
        let key = keys
            .iter()
            .find(|(path, _)| *path == row.path)
            .map(|(_, key)| key);
        let unchanged = entry.action == "unchanged";
        let pending = row.enabled && !unchanged;
        let effective = match (row.enabled, row.port) {
            _ if pending => "pending",
            (false, _) => "disabled",
            (true, Some(_)) if native.listening(owner, &row.path).await => "listening",
            (true, Some(_)) => "unavailable",
            (true, None) => "configured",
        };
        let operation = if unchanged {
            None
        } else {
            if let Some(previous) = entry
                .previous
                .as_ref()
                .filter(|previous| previous.provider != row.provider)
            {
                state.wake_mapping_provider(&previous.provider).await;
            }
            super::lifecycle::operation_id(state, owner, &row.path).await?
        };
        if !unchanged
            && !row.enabled
            && let Some(previous) = entry.previous.as_ref().filter(|previous| previous.enabled)
        {
            closed.push((previous, operation));
        }
        results.push(
            json!({"path": row.path, "effective": effective, "operation_id": operation,
            "status": if unchanged { "already_current" } else if pending { "pending" } else { "applied" },
            "access_key": key}),
        );
    }
    drop(guard);
    for (row, operation) in closed {
        hooks.notify_mapping_closed(
            state,
            owner,
            row.into(),
            operation,
            CloseMapping::DisableInPlan,
        );
    }
    Ok(Json(json!({"entries": results})))
}

fn requires_registration(entry: &Entry) -> bool {
    entry.previous.is_none() || entry.desired.enabled
}

async fn compile(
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

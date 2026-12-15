//! 预览映射清单的差异，以同一基线一次提交全部变更。

use super::{port_error, prepare_registration_hook, reserve};
use crate::{Api, ApiError, auth, failure, role_permissions::recheck_config_write, write_guard};
use axum::{
    Extension, Json, Router,
    extract::State as AppState,
    http::{HeaderMap, Method, StatusCode},
    routing::post,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::HashMap, sync::Arc};
use tokio::sync::Semaphore;
use tunnel_authorization::Permission;
use tunnel_gateway::{CloseMapping, NativeIngress, PortChange, ServerHooks};
use tunnel_session::State;
use tunnel_storage::{Mapping, NativeBackend};

mod compile;
mod validation;

use compile::compile;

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

    fn authorize(&self, access: (bool, bool)) -> Result<(), ApiError> {
        if self.entries.iter().any(|entry| {
            if entry.previous.is_none() {
                !access.0
            } else {
                !access.1
            }
        }) {
            return Err(ApiError(
                StatusCode::FORBIDDEN,
                "映射计划包含未授权的新建或编辑操作",
            ));
        }
        Ok(())
    }
}

async fn preview(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(permissions): Extension<crate::RolePermissions>,
    headers: HeaderMap,
    Json(input): Json<PreviewInput>,
) -> Api {
    write_guard(&headers)?;
    let _guard = state.mapping_gate.read().await;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let access =
        crate::role_permissions::mapping_plan_access(&permissions, &state, &headers).await?;
    let plan = compile(&state, &native, &account.username, input.mappings).await?;
    plan.authorize(access)?;
    Ok(Json(json!({
        "baseline": plan.baseline, "valid": plan.valid(), "entries": plan.entries,
        "capacity_error": plan.capacity_error,
    })))
}

async fn apply(
    AppState(state): AppState<Arc<State>>,
    Extension(native): Extension<Arc<NativeIngress>>,
    Extension(hooks): Extension<ServerHooks>,
    Extension(permissions): Extension<crate::RolePermissions>,
    headers: HeaderMap,
    Json(input): Json<ApplyInput>,
) -> Api {
    write_guard(&headers)?;
    let account = auth(&state, &headers, Permission::Configure).await?;
    let access =
        crate::role_permissions::mapping_plan_access(&permissions, &state, &headers).await?;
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
            plan.authorize(access)?;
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
        publish(
            &state,
            &native,
            owner,
            input,
            labels,
            &hooks,
            (&permissions, &headers),
        )
        .await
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
    (permissions, headers): (&crate::RolePermissions, &HeaderMap),
) -> Api {
    let guard = state.mapping_gate.write().await;
    recheck_config_write(
        permissions,
        state,
        headers,
        owner,
        "/api/v1/mapping-plan/apply",
        &Method::POST,
    )
    .await?;
    let access = crate::role_permissions::mapping_plan_access(permissions, state, headers).await?;
    let mut plan = compile(state, native, owner, input.mappings).await?;
    plan.authorize(access)?;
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
        let needs_inactive_reservation = !entry.desired.enabled
            && entry.desired.port.is_some()
            && entry
                .previous
                .as_ref()
                .is_none_or(|previous| previous.port != entry.desired.port);
        let change = if needs_inactive_reservation {
            native
                .reserve_inactive_port(owner, &entry.desired)
                .await
                .map_err(super::port_error)?
        } else {
            change
        };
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
        if row.enabled && row.provider != tunnel_storage::SERVER_PROVIDER {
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
        let pending = row.enabled && !unchanged && row.provider != tunnel_storage::SERVER_PROVIDER;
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
            if let Some(previous) = entry.previous.as_ref().filter(|previous| {
                previous.provider != row.provider
                    && previous.provider != tunnel_storage::SERVER_PROVIDER
            }) {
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

//! 管理会话的页面与操作授权，可即时保存委派角色的授权范围。

mod catalog;
mod persistence;
mod routes;

use crate::{Api, ApiError, accounts, failure, projects, write_guard};
use anyhow::{Context, Result, ensure};
use axum::{
    Extension, Json, Router,
    extract::{MatchedPath, Path as RoutePath, Request, State as AppState},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::Response,
    routing::get,
};
use catalog::{CATALOG, EMPTY_GRANTS, Grants, ROLES, default_grants};
use routes::{DEVICES, MAPPINGS, Required, STATUS, required};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::{Mutex, RwLock};
use tunnel_session::State;
use tunnel_storage::Account;

#[derive(Clone, Default, Deserialize, Serialize)]
struct Policy(BTreeMap<String, StoredGrant>);

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredGrant {
    revision: u64,
    grants: Arc<Grants>,
}

#[derive(Clone)]
pub struct RolePermissions(Arc<Inner>);

struct Inner {
    path: PathBuf,
    policy: RwLock<Policy>,
    update: Mutex<()>,
}

impl RolePermissions {
    pub async fn open(data: &Path) -> Result<Self> {
        let path = data.join("console-role-permissions.json");
        let read = path.clone();
        let mut policy = tokio::task::spawn_blocking(move || persistence::load(&read)).await??;
        for stored in policy.0.values_mut() {
            let grants = Arc::make_mut(&mut stored.grants);
            *grants = std::mem::take(grants)
                .into_iter()
                .map(|grant| {
                    if grant == "page.devices" {
                        "page.clients".to_owned()
                    } else if let Some(action) = grant.strip_prefix("devices.") {
                        format!("clients.{action}")
                    } else {
                        grant
                    }
                })
                .collect();
        }
        for (role, stored) in &policy.0 {
            ensure!(ROLES.contains(&role.as_str()), "角色授权包含未知或保留角色");
            ensure!(stored.revision > 0, "角色授权版本无效");
            validate(role, &stored.grants).with_context(|| format!("校验角色 {role} 的授权"))?;
        }
        Ok(Self(Arc::new(Inner {
            path,
            policy: RwLock::new(policy),
            update: Mutex::new(()),
        })))
    }

    async fn commit(self, role: String, input: StoredGrant) -> Result<serde_json::Value, ApiError> {
        let _update = self.0.update.lock().await;
        let mut next = self.0.policy.read().await.clone();
        let revision = next.0.get(&role).map_or(0, |stored| stored.revision);
        if revision != input.revision {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "角色授权已更新，请刷新后重试",
            ));
        }
        let revision = revision
            .checked_add(1)
            .ok_or_else(|| failure("角色授权版本溢出"))?;
        next.0.insert(
            role.clone(),
            StoredGrant {
                revision,
                grants: input.grants,
            },
        );
        let path = self.0.path.clone();
        let disk = next.clone();
        tokio::task::spawn_blocking(move || persistence::save(&path, &disk))
            .await
            .map_err(failure)?
            .map_err(failure)?;
        let row = describe(&next, &role);
        *self.0.policy.write().await = next;
        Ok(row)
    }
}

fn validate(role: &str, grants: &Grants) -> Result<()> {
    let allowed = default_grants(role);
    ensure!(
        grants.is_subset(allowed),
        "授权包含未定义或超出该角色上限的权限"
    );
    ensure!(
        CATALOG.iter().all(|item| {
            !grants.contains(item.key) || item.page.is_none_or(|page| grants.contains(page))
        }),
        "操作授权需要对应页面的查看授权"
    );
    Ok(())
}

fn describe(policy: &Policy, role: &str) -> serde_json::Value {
    let defaults = default_grants(role);
    let stored = policy.0.get(role);
    json!({
        "role": role,
        "grants": stored.map_or(defaults, |entry| &entry.grants),
        "default_grants": defaults,
        "max_grants": defaults,
        "revision": stored.map_or(0, |entry| entry.revision)
    })
}

fn allows(grants: &Grants, requirement: Required) -> bool {
    let any = |items: &[&str]| items.iter().any(|item| grants.contains(*item));
    match requirement {
        Required::Baseline => true,
        Required::Any(items) => any(items),
        Required::Personal(items) | Required::All(items) => {
            items.iter().all(|item| grants.contains(*item))
        }
        Required::Snapshot => any(STATUS) && any(DEVICES) && any(MAPPINGS),
        Required::ProjectOwner => grants.contains("projects.manage"),
        Required::Unknown => false,
    }
}

fn denied() -> ApiError {
    ApiError(StatusCode::FORBIDDEN, "当前账号未获此功能授权")
}

async fn session(state: &State, headers: &HeaderMap) -> Result<Account, ApiError> {
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(denied());
    }
    accounts::session_account(state, headers).await
}

async fn personal_admin(state: &State, headers: &HeaderMap) -> Result<Account, ApiError> {
    let account = session(state, headers).await?;
    if projects::requested(headers)?.is_some() || account.role != "admin" || account.must_change {
        return Err(denied());
    }
    Ok(account)
}

async fn effective(
    permissions: &RolePermissions,
    state: &State,
    headers: &HeaderMap,
    account: &Account,
    personal: bool,
) -> Result<Arc<Grants>, ApiError> {
    if account.must_change {
        return Ok(Arc::clone(&EMPTY_GRANTS));
    }
    if !personal && let Some(project) = projects::requested(headers)? {
        let scope = state
            .db
            .project_scope(&project, &account.username)
            .await
            .map_err(failure)?
            .ok_or_else(denied)?;
        let role = match scope.role.as_str() {
            "owner" | "editor" => "operator",
            "viewer" => "viewer",
            _ => return Err(denied()),
        };
        let mut grants = default_grants(role).as_ref().clone();
        for key in ["protocols.manage", "projects.create", "projects.manage"] {
            grants.remove(key);
        }
        let personal = personal_grants(permissions, &account.role).await;
        for key in ["page.targetPresets", "targetPresets.manage"] {
            if personal.contains(key) {
                grants.insert(key.into());
            } else {
                grants.remove(key);
            }
        }
        for key in ["clients.delete", "clients.key"] {
            if !personal.contains(key) {
                grants.remove(key);
            }
        }
        // 项目工作区保留成员角色的资源边界，项目创建始终检查个人角色授权。
        if personal.contains("projects.create") {
            grants.insert("projects.create".into());
        }
        if scope.role == "owner" && personal.contains("projects.manage") {
            grants.insert("projects.manage".into());
        }
        return Ok(Arc::new(grants));
    }
    Ok(personal_grants(permissions, &account.role).await)
}

async fn personal_grants(permissions: &RolePermissions, role: &str) -> Arc<Grants> {
    permissions.0.policy.read().await.0.get(role).map_or_else(
        || Arc::clone(default_grants(role)),
        |custom| Arc::clone(&custom.grants),
    )
}

pub(super) async fn mapping_plan_access(
    permissions: &RolePermissions,
    state: &State,
    headers: &HeaderMap,
) -> Result<(bool, bool), ApiError> {
    if headers.contains_key(header::AUTHORIZATION) {
        return Ok((true, true));
    }
    let account = session(state, headers).await?;
    let grants = effective(permissions, state, headers, &account, false).await?;
    Ok((
        grants.contains("mappings.create"),
        grants.contains("mappings.edit"),
    ))
}

pub(super) async fn authorize(
    permissions: &RolePermissions,
    state: &State,
    headers: &HeaderMap,
    template: &str,
    method: &axum::http::Method,
) -> Result<(), ApiError> {
    let requirement = required(template, method);
    if matches!(requirement, Required::Baseline) {
        return Ok(());
    }
    let personal_only = matches!(requirement, Required::Personal(_));
    if personal_only
        && (headers.contains_key(header::AUTHORIZATION) || projects::requested(headers)?.is_some())
    {
        return Err(denied());
    }
    if headers.contains_key(header::AUTHORIZATION) {
        // 服务凭据进入原有项目授权链，拒绝同时携带可被处理器用于网页认证的会话。
        if accounts::session(headers).is_some() || matches!(requirement, Required::Unknown) {
            return Err(denied());
        }
        return Ok(());
    }
    let account = session(state, headers).await?;
    let personal = personal_only
        || matches!(requirement, Required::ProjectOwner)
        || template == "/api/v1/projects";
    let grants = effective(permissions, state, headers, &account, personal).await?;
    if !allows(&grants, requirement) {
        return Err(denied());
    }
    Ok(())
}

async fn guard(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    if let Some(template) = request.extensions().get::<MatchedPath>()
        && template.as_str().starts_with("/api/v1/")
    {
        authorize(
            &permissions,
            &state,
            request.headers(),
            template.as_str(),
            request.method(),
        )
        .await?;
    }
    Ok(next.run(request).await)
}

async fn current(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
) -> Api {
    let account = session(&state, &headers).await?;
    let grants = effective(&permissions, &state, &headers, &account, false).await?;
    Ok(Json(json!({"role": account.role, "grants": grants})))
}

async fn list(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
) -> Api {
    personal_admin(&state, &headers).await?;
    let policy = permissions.0.policy.read().await;
    let roles: Vec<_> = ROLES.iter().map(|role| describe(&policy, role)).collect();
    Ok(Json(json!({"roles": roles, "catalog": CATALOG})))
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    RoutePath(role): RoutePath<String>,
    headers: HeaderMap,
    Json(input): Json<StoredGrant>,
) -> Api {
    write_guard(&headers)?;
    personal_admin(&state, &headers).await?;
    if !ROLES.contains(&role.as_str()) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "仅支持修改内置委派角色"));
    }
    validate(&role, &input.grants).map_err(|_| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "授权超出角色上限或缺少对应的页面权限",
        )
    })?;
    let row = tokio::spawn(async move {
        let _guard = state.mapping_gate.write().await;
        let actor = personal_admin(&state, &headers).await?;
        let row = permissions.commit(role.clone(), input).await?;
        state
            .history
            .operation(&actor.username, &role, "update_role_permissions", "success");
        Ok::<_, ApiError>(row)
    })
    .await
    .map_err(failure)??;
    Ok(Json(row))
}

pub(super) fn attach(router: Router<Arc<State>>, state: Arc<State>) -> Router<Arc<State>> {
    router
        .route("/api/v1/permissions", get(current))
        .route("/api/v1/role-permissions", get(list))
        .route(
            "/api/v1/role-permissions/{role}",
            axum::routing::put(update),
        )
        .route_layer(middleware::from_fn_with_state(state, guard))
}

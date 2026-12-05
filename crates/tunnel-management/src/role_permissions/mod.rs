//! 管理会话的页面与操作授权，可即时保存用户角色的授权范围。

mod catalog;
mod config_access;
mod persistence;
mod routes;
pub(super) use config_access::mapping_plan_access;
pub(crate) use config_access::{can_edit_config, recheck_config_write};

use crate::{Api, ApiError, accounts::session_account, failure, write_guard};
use anyhow::{Context, Result, ensure};
use axum::{
    Extension, Json, Router,
    extract::{MatchedPath, Path as RoutePath, Request, State as AppState},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::get,
};
use catalog::{CATALOG, EMPTY_GRANTS, Grants, USER_ROLE, grant_ceiling};
use routes::{DEVICES, MAPPINGS, Required, STATUS, required};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::{Mutex, RwLock};
use tunnel_session::State;
use tunnel_storage::Account;

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<StoredGrant>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredGrant {
    revision: u64,
    enabled: bool,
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
    /// 校验用户角色的持久授权，缺少配置时按禁用和无权限处理
    pub async fn open(data: &Path) -> Result<Self> {
        let path = data.join("console-role-permissions.json");
        let read = path.clone();
        let policy = tokio::task::spawn_blocking(move || persistence::load(&read)).await??;
        if let Some(stored) = &policy.user {
            ensure!(stored.revision > 0, "角色授权版本无效");
            validate(&stored.grants).context("校验用户角色权限")?;
        }
        Ok(Self(Arc::new(Inner {
            path,
            policy: RwLock::new(policy),
            update: Mutex::new(()),
        })))
    }

    /// 登录签发持有映射读锁时检查用户角色启停
    pub(crate) async fn sign_in_allowed(&self, account: &Account) -> bool {
        match account.role.as_str() {
            "admin" => account.username == "admin",
            USER_ROLE if account.username != "admin" => self
                .0
                .policy
                .read()
                .await
                .user
                .as_ref()
                .is_some_and(|entry| entry.enabled),
            _ => false,
        }
    }

    /// 串行比较版本和落盘，持久化成功后才向后续请求发布新授权
    async fn commit(&self, input: StoredGrant) -> Result<serde_json::Value, ApiError> {
        let _update = self.0.update.lock().await;
        let revision = self
            .0
            .policy
            .read()
            .await
            .user
            .as_ref()
            .map_or(0, |stored| stored.revision);
        if revision != input.revision {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "角色授权已更新，请刷新后重试",
            ));
        }
        let revision = revision
            .checked_add(1)
            .ok_or_else(|| failure("角色授权版本溢出"))?;
        let next = Policy {
            user: Some(StoredGrant { revision, ..input }),
        };
        let path = self.0.path.clone();
        let disk = next.clone();
        tokio::task::spawn_blocking(move || persistence::save(&path, &disk))
            .await
            .map_err(failure)?
            .map_err(failure)?;
        let row = describe(&next);
        *self.0.policy.write().await = next;
        Ok(row)
    }
}

fn validate(grants: &Grants) -> Result<()> {
    let allowed = grant_ceiling(USER_ROLE);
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

fn describe(policy: &Policy) -> serde_json::Value {
    let stored = policy.user.as_ref();
    json!({
        "role": USER_ROLE,
        "enabled": stored.is_some_and(|entry| entry.enabled),
        "default_enabled": false,
        "grants": stored.map_or(&*EMPTY_GRANTS, |entry| &entry.grants),
        "default_grants": &*EMPTY_GRANTS,
        "max_grants": grant_ceiling(USER_ROLE),
        "revision": stored.map_or(0, |entry| entry.revision)
    })
}

fn allows(grants: &Grants, requirement: Required) -> bool {
    let any = |items: &[&str]| items.iter().any(|item| grants.contains(*item));
    match requirement {
        Required::Baseline => true,
        Required::Any(items) => any(items),
        Required::All(items) => items.iter().all(|item| grants.contains(*item)),
        Required::Snapshot => any(STATUS) && any(DEVICES) && any(MAPPINGS),
        Required::Unknown => false,
    }
}

fn denied() -> ApiError {
    ApiError(StatusCode::FORBIDDEN, "当前账号未获此功能授权")
}

pub(super) async fn admin_session(state: &State, headers: &HeaderMap) -> Result<Account, ApiError> {
    let account = session_account(state, headers).await?;
    if account.username != "admin" || account.role != "admin" || account.must_change {
        return Err(denied());
    }
    Ok(account)
}

async fn effective(permissions: &RolePermissions, account: &Account) -> Arc<Grants> {
    if account.must_change {
        return Arc::clone(&EMPTY_GRANTS);
    }
    match account.role.as_str() {
        "admin" if account.username == "admin" => Arc::clone(grant_ceiling("admin")),
        USER_ROLE if account.username != "admin" => permissions
            .0
            .policy
            .read()
            .await
            .user
            .as_ref()
            .filter(|entry| entry.enabled)
            .map_or_else(
                || Arc::clone(&EMPTY_GRANTS),
                |entry| Arc::clone(&entry.grants),
            ),
        _ => Arc::clone(&EMPTY_GRANTS),
    }
}

/// 按匹配的路由模板和 HTTP 方法查权限，基础路由的会话要求由处理器决定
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
    let account = session_account(state, headers).await?;
    let grants = effective(permissions, &account).await;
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
    let account = session_account(&state, &headers).await?;
    let grants = effective(&permissions, &account).await;
    Ok(Json(json!({"role": account.role, "grants": grants})))
}

async fn list(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    headers: HeaderMap,
) -> Api {
    admin_session(&state, &headers).await?;
    let policy = permissions.0.policy.read().await;
    Ok(Json(
        json!({"roles": [describe(&policy)], "catalog": CATALOG}),
    ))
}

async fn update(
    AppState(state): AppState<Arc<State>>,
    Extension(permissions): Extension<RolePermissions>,
    RoutePath(role): RoutePath<String>,
    headers: HeaderMap,
    Json(input): Json<StoredGrant>,
) -> Api {
    write_guard(&headers)?;
    admin_session(&state, &headers).await?;
    if role != USER_ROLE {
        return Err(ApiError(StatusCode::BAD_REQUEST, "仅支持修改用户角色权限"));
    }
    validate(&input.grants).map_err(|_| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "授权超出角色上限或缺少对应的页面权限",
        )
    })?;
    let row = tokio::spawn(async move {
        let _guard = state.mapping_gate.write().await;
        let actor = admin_session(&state, &headers).await?;
        let enabled = input.enabled;
        let row = permissions.commit(input).await?;
        if !enabled {
            state
                .sessions
                .lock()
                .await
                .retain(|_, session| session.username == "admin");
        }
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

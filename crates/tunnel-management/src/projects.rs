//! 项目管理仅接受登录会话，数据 API 可使用当前项目的服务账号。

use crate::{
    Api, ApiError,
    accounts::{check_permission, session_account},
    failure, write_guard,
};
use axum::{
    Json, Router,
    extract::{Path, State as AppState},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    routing::get,
};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::{
    Account,
    projects::{ProjectError, ProjectScope},
};
use uuid::Uuid;

pub(super) fn router() -> Router<Arc<State>> {
    Router::new()
        .route("/api/v1/projects", get(list).post(create))
        .route(
            "/api/v1/projects/{project}/members",
            get(members).put(set_member),
        )
        .route(
            "/api/v1/projects/{project}/services",
            get(services).post(create_service),
        )
        .route(
            "/api/v1/projects/{project}/services/{service}",
            axum::routing::delete(revoke_service),
        )
}

pub(super) fn requested(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
    headers
        .get("x-xigexb-project")
        .map(|value| {
            let text = value.to_str().map_err(|_| forbidden())?;
            Ok(Uuid::parse_str(text).map_err(|_| forbidden())?.to_string())
        })
        .transpose()
}

fn forbidden() -> ApiError {
    ApiError(StatusCode::FORBIDDEN, "当前账号无权访问该项目")
}

fn scoped(scope: ProjectScope, permission: Permission) -> Result<Account, ApiError> {
    match permission {
        Permission::Read | Permission::Configure => (),
        _ => return Err(forbidden()),
    }
    let role = match scope.role.as_str() {
        "viewer" => "viewer",
        "owner" | "editor" => "operator",
        _ => return Err(forbidden()),
    };
    check_permission(
        Account {
            username: scope.owner,
            role: role.to_owned(),
            password: String::new(),
            must_change: false,
            enabled: true,
            revision: 0,
        },
        permission,
    )
}

pub(super) async fn member_auth(
    state: &State,
    project: &str,
    account: Account,
    permission: Permission,
) -> Result<Account, ApiError> {
    if account.must_change {
        return check_permission(account, permission);
    }
    let scope = state
        .db
        .project_scope(project, &account.username)
        .await
        .map_err(failure)?
        .ok_or_else(forbidden)?;
    scoped(scope, permission)
}

pub(super) async fn service_auth(
    state: &State,
    value: &HeaderValue,
    project: Option<&str>,
    permission: Permission,
) -> Result<Account, ApiError> {
    let invalid = || ApiError(StatusCode::UNAUTHORIZED, "服务账号凭据无效");
    let token = value
        .to_str()
        .ok()
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| tunnel_protocol::valid_private_secret(value))
        .ok_or_else(invalid)?;
    let digest = tunnel_pki::fingerprint(token.as_bytes());
    let scope = state
        .db
        .project_service_scope(&digest)
        .await
        .map_err(failure)?
        .ok_or_else(invalid)?;
    if project.is_some_and(|project| project != scope.project) {
        return Err(forbidden());
    }
    scoped(scope, permission)
}

async fn human(
    state: &State,
    headers: &HeaderMap,
    permission: Permission,
) -> Result<Account, ApiError> {
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(forbidden());
    }
    check_permission(session_account(state, headers).await?, permission)
}

async fn owner(
    state: &State,
    headers: &HeaderMap,
    project: Uuid,
) -> Result<(Account, ProjectScope), ApiError> {
    let account = human(state, headers, Permission::Read).await?;
    let scope = state
        .db
        .project_scope(&project.to_string(), &account.username)
        .await
        .map_err(failure)?
        .filter(|scope| scope.role == "owner")
        .ok_or_else(forbidden)?;
    Ok((account, scope))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Name {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    username: String,
    role: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Service {
    name: String,
    role: String,
}

fn project_error(error: anyhow::Error) -> ApiError {
    match error.downcast_ref::<ProjectError>() {
        Some(kind) => ApiError(
            if matches!(kind, ProjectError::MemberMissing) {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::CONFLICT
            },
            kind.message(),
        ),
        None => {
            tracing::warn!(%error, "项目数据写入失败");
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "服务暂时无法保存项目配置，请稍后重试",
            )
        }
    }
}

fn name<'a>(
    input: &'a str,
    missing: &'static str,
    invalid: &'static str,
) -> Result<&'a str, ApiError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(ApiError(StatusCode::BAD_REQUEST, missing));
    }
    if input.len() > 240 || input.chars().any(char::is_control) {
        return Err(ApiError(StatusCode::BAD_REQUEST, invalid));
    }
    Ok(input)
}

fn validate_role(role: &str) -> Result<(), ApiError> {
    if !matches!(role, "viewer" | "editor") {
        return Err(ApiError(StatusCode::BAD_REQUEST, "请选择只读或编辑权限"));
    }
    Ok(())
}

async fn list(AppState(state): AppState<Arc<State>>, headers: HeaderMap) -> Api {
    let account = human(&state, &headers, Permission::Read).await?;
    let rows = state
        .db
        .projects(&account.username)
        .await
        .map_err(failure)?;
    Ok(Json(json!(rows)))
}

async fn create(
    AppState(state): AppState<Arc<State>>,
    headers: HeaderMap,
    Json(input): Json<Name>,
) -> Api {
    write_guard(&headers)?;
    let _guard = state.mapping_gate.write().await;
    let actor = human(&state, &headers, Permission::Configure).await?;
    let project_name = name(
        &input.name,
        "请填写项目名称",
        "项目名称最多 240 字节，且不能包含控制字符",
    )?;
    let project = state
        .db
        .create_project(&actor.username, project_name)
        .await
        .map_err(project_error)?;
    state
        .history
        .operation(&project.owner, &actor.username, "create_project", "success");
    Ok(Json(json!(project)))
}

async fn members(
    AppState(state): AppState<Arc<State>>,
    Path(project): Path<Uuid>,
    headers: HeaderMap,
) -> Api {
    let (_, scope) = owner(&state, &headers, project).await?;
    let rows = state
        .db
        .project_members(&scope.project)
        .await
        .map_err(failure)?;
    Ok(Json(json!(rows)))
}

async fn set_member(
    AppState(state): AppState<Arc<State>>,
    Path(project): Path<Uuid>,
    headers: HeaderMap,
    Json(input): Json<Member>,
) -> Api {
    write_guard(&headers)?;
    let _guard = state.mapping_gate.write().await;
    let (actor, scope) = owner(&state, &headers, project).await?;
    let username = input.username.trim();
    if username.is_empty() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "请填写已有账号"));
    }
    if username.len() > 40 || username.chars().any(char::is_control) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "成员账号最多 40 字节，且不能包含控制字符",
        ));
    }
    if let Some(role) = &input.role {
        validate_role(role)?;
    }
    if !state
        .db
        .set_project_member(
            &scope.project,
            &actor.username,
            username,
            input.role.as_deref(),
        )
        .await
        .map_err(project_error)?
    {
        return Err(forbidden());
    }
    let action = if input.role.is_some() {
        "set_project_member"
    } else {
        "remove_project_member"
    };
    state
        .history
        .operation(&scope.owner, username, action, "success");
    Ok(Json(json!({"ok": true})))
}

async fn services(
    AppState(state): AppState<Arc<State>>,
    Path(project): Path<Uuid>,
    headers: HeaderMap,
) -> Api {
    let (_, scope) = owner(&state, &headers, project).await?;
    let rows = state
        .db
        .project_services(&scope.project)
        .await
        .map_err(failure)?;
    Ok(Json(json!(rows)))
}

async fn create_service(
    AppState(state): AppState<Arc<State>>,
    Path(project): Path<Uuid>,
    headers: HeaderMap,
    Json(input): Json<Service>,
) -> Api {
    write_guard(&headers)?;
    let _guard = state.mapping_gate.write().await;
    let (actor, scope) = owner(&state, &headers, project).await?;
    let service_name = name(
        &input.name,
        "请填写凭据名称",
        "凭据名称最多 240 字节，且不能包含控制字符",
    )?;
    validate_role(&input.role)?;
    let (service, token) = state
        .db
        .create_project_service(&scope.project, &actor.username, service_name, &input.role)
        .await
        .map_err(project_error)?
        .ok_or_else(forbidden)?;
    state.history.operation(
        &scope.owner,
        &service.id,
        "create_project_service",
        "success",
    );
    Ok(Json(json!({"service": service, "token": token})))
}

async fn revoke_service(
    AppState(state): AppState<Arc<State>>,
    Path((project, service)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Api {
    write_guard(&headers)?;
    let _guard = state.mapping_gate.write().await;
    let (actor, scope) = owner(&state, &headers, project).await?;
    let service = service.to_string();
    if !state
        .db
        .revoke_project_service(&scope.project, &actor.username, &service)
        .await
        .map_err(failure)?
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "项目服务账号不存在"));
    }
    state
        .history
        .operation(&scope.owner, &service, "revoke_project_service", "success");
    Ok(Json(json!({"ok": true})))
}

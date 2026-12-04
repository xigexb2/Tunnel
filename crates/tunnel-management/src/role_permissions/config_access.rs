//! 复核持久化配置的编辑权限与工作区归属。

use super::{RolePermissions, allows, denied, effective, required, session};
use crate::{ApiError, auth};
use axum::http::{HeaderMap, Method, header};
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::Account;

pub(crate) async fn can_edit_config(
    permissions: &RolePermissions,
    state: &State,
    headers: &HeaderMap,
    account: &Account,
    template: &str,
    method: &Method,
) -> Result<bool, ApiError> {
    if !tunnel_authorization::allows(&account.role, account.must_change, Permission::Configure) {
        return Ok(false);
    }
    if headers.contains_key(header::AUTHORIZATION) {
        // 调用方已认证服务账号，资源操作权限由项目服务角色决定。
        return Ok(true);
    }
    let account = session(state, headers).await?;
    let grants = effective(permissions, state, headers, &account, false).await?;
    Ok(allows(&grants, required(template, method)))
}

pub(crate) async fn recheck_config_write(
    permissions: &RolePermissions,
    state: &State,
    headers: &HeaderMap,
    owner: &str,
    template: &str,
    method: &Method,
) -> Result<(), ApiError> {
    let account = auth(state, headers, Permission::Configure).await?;
    if account.username != owner
        || !can_edit_config(permissions, state, headers, &account, template, method).await?
    {
        return Err(denied());
    }
    Ok(())
}

pub(crate) async fn mapping_plan_access(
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

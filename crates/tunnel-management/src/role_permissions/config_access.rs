//! 复核持久化配置的编辑权限与资源归属。

use super::{RolePermissions, allows, denied, effective, required};
use crate::{ApiError, accounts::session_account, auth};
use axum::http::{HeaderMap, Method};
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::Account;

pub(crate) async fn can_edit_config(
    permissions: &RolePermissions,
    account: &Account,
    template: &str,
    method: &Method,
) -> bool {
    if !tunnel_authorization::allows(&account.role, account.must_change, Permission::Configure) {
        return false;
    }
    let grants = effective(permissions, account).await;
    allows(&grants, required(template, method))
}

/// 调用方持有映射写锁时重新检查会话、操作能力以及资源所属账号
pub(crate) async fn recheck_config_write(
    permissions: &RolePermissions,
    state: &State,
    headers: &HeaderMap,
    owner: &str,
    template: &str,
    method: &Method,
) -> Result<(), ApiError> {
    let account = auth(state, headers, Permission::Configure).await?;
    if account.username != owner || !can_edit_config(permissions, &account, template, method).await
    {
        return Err(denied());
    }
    Ok(())
}

/// 元组先返回创建权限，再返回编辑权限，供计划预览和提交分别筛选操作
pub(crate) async fn mapping_plan_access(
    permissions: &RolePermissions,
    state: &State,
    headers: &HeaderMap,
) -> Result<(bool, bool), ApiError> {
    let account = session_account(state, headers).await?;
    let grants = effective(permissions, &account).await;
    Ok((
        grants.contains("mappings.create"),
        grants.contains("mappings.edit"),
    ))
}

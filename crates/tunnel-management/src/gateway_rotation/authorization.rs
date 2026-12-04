//! 平台证书与密钥轮换的会话授权

use crate::{ApiError, accounts, write_guard};
use axum::http::{HeaderMap, StatusCode, header};
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::Account;

async fn session(state: &State, headers: &HeaderMap) -> Result<Account, ApiError> {
    if headers.contains_key(header::AUTHORIZATION) || headers.contains_key("x-xigexb-project") {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "证书和密钥轮换需要个人空间的登录会话",
        ));
    }
    accounts::session_account(state, headers).await
}

pub(super) async fn rotation_account(
    state: &State,
    headers: &HeaderMap,
) -> Result<Account, ApiError> {
    accounts::check_permission(session(state, headers).await?, Permission::Maintenance)
}

pub(super) async fn rotation_admin(
    state: &State,
    headers: &HeaderMap,
) -> Result<Account, ApiError> {
    write_guard(headers)?;
    accounts::check_permission(session(state, headers).await?, Permission::Accounts)
}

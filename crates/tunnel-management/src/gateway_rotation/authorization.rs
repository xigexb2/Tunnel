//! 平台证书与密钥轮换的会话授权

use crate::{ApiError, accounts, write_guard};
use axum::http::HeaderMap;
use tunnel_authorization::Permission;
use tunnel_session::State;
use tunnel_storage::Account;

pub(super) async fn rotation_account(
    state: &State,
    headers: &HeaderMap,
) -> Result<Account, ApiError> {
    accounts::auth(state, headers, Permission::Maintenance).await
}

pub(super) async fn rotation_admin(
    state: &State,
    headers: &HeaderMap,
) -> Result<Account, ApiError> {
    write_guard(headers)?;
    accounts::auth(state, headers, Permission::Accounts).await
}

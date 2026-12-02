//! 根据当前账号版本应用管理员提交的权限变更。

use crate::{AccessChange, Account, AccountAccessUpdate};

pub(super) fn apply_access(
    mut account: Account,
    update: &AccountAccessUpdate<'_>,
) -> AccessChange<(Account, bool)> {
    if account.role == "admin" {
        return AccessChange::Protected;
    }
    if account.revision != update.expected_revision {
        return AccessChange::Conflict;
    }
    let was_usable = account.enabled && account.role != "viewer";
    account.enabled = update.enabled.unwrap_or(account.enabled);
    if let Some(role) = update.role {
        account.role = role.to_owned();
    }
    if let Some(password) = update.password_hash {
        account.password = password.to_owned();
        account.must_change = true;
    }
    let revoke = was_usable && (!account.enabled || account.role == "viewer");
    AccessChange::Applied((account, revoke))
}

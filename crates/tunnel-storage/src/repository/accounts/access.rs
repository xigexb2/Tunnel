//! 根据当前账号版本应用管理员提交的权限变更。

use crate::{AccessChange, Account, AccountAccessUpdate};

pub(super) fn apply_access(
    mut account: Account,
    update: &AccountAccessUpdate<'_>,
) -> AccessChange<(Account, bool)> {
    if account.username == "admin" || account.role != "user" {
        return AccessChange::Protected;
    }
    if account.revision != update.expected_revision {
        return AccessChange::Conflict;
    }
    let was_enabled = account.enabled;
    account.enabled = update.enabled.unwrap_or(account.enabled);
    if let Some(password) = update.password_hash {
        account.password = password.to_owned();
        account.must_change = true;
    }
    let revoke = was_enabled && !account.enabled;
    AccessChange::Applied((account, revoke))
}

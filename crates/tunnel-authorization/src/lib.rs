#![forbid(unsafe_code)]

//! 权限策略集中在此，资源关系由存储查询校验。

#[derive(Clone, Copy)]
pub enum Permission {
    Profile,
    Read,
    Configure,
    Maintenance,
    Accounts,
}

/// 账号角色和当前账号属性必须同时允许操作。
pub fn allows(role: &str, must_change: bool, permission: Permission) -> bool {
    if matches!(permission, Permission::Profile) {
        return true;
    }
    if must_change {
        return false;
    }
    match role {
        "admin" => true,
        "maintainer" => matches!(
            permission,
            Permission::Read | Permission::Configure | Permission::Maintenance
        ),
        "operator" => matches!(permission, Permission::Read | Permission::Configure),
        "viewer" => matches!(permission, Permission::Read),
        _ => false,
    }
}

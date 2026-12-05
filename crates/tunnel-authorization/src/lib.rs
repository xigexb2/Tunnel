#![forbid(unsafe_code)]

//! 权限策略集中在此，资源关系由存储查询校验。

/// 账号层面的操作权限，资源所有权和授权关系由调用方校验
#[derive(Clone, Copy)]
pub enum Permission {
    Profile,
    Read,
    Configure,
    Maintenance,
    Accounts,
}

/// 根据已认证账号的角色和改密状态判断权限，未知角色仅可进入个人资料
pub fn allows(role: &str, must_change: bool, permission: Permission) -> bool {
    // 强制改密期间仍须保留个人资料入口，使账号能完成改密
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

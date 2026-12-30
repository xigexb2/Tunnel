//! 浏览器角色授权的管理接口与生效授权契约。

use super::{array, object, operation, parameter, reference};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value, write: &Value) {
    let role = parameter(
        "role",
        "path",
        true,
        json!({"type":"string","enum":["user"]}),
    );
    let grants = json!({"type":"array","items":{"type":"string"},"uniqueItems":true});
    let revision = json!({"type":"integer","minimum":0});
    let schemas = &mut document["components"]["schemas"];
    schemas["ConsolePermissions"] = object(
        &["role", "grants"],
        json!({"role":reference("AccountRole"),"grants":grants}),
    );
    schemas["ConsoleRoleGrant"] = object(
        &[
            "role",
            "enabled",
            "default_enabled",
            "grants",
            "default_grants",
            "max_grants",
            "revision",
        ],
        json!({
            "role":{"type":"string","enum":["admin","user"]},"enabled":{"type":"boolean"},"default_enabled":{"type":"boolean"},
            "grants":grants,"default_grants":grants,"max_grants":grants,"revision":revision
        }),
    );
    schemas["ConsoleCapability"] = object(
        &["key", "label", "group", "action"],
        json!({"key":{"type":"string"},"label":{"type":"string"},"group":{"type":"string"},"action":{"type":"boolean"},"page":{"type":"string"}}),
    );
    schemas["ConsoleRolePermissions"] = object(
        &["roles", "catalog"],
        json!({"roles":array("ConsoleRoleGrant"),"catalog":array("ConsoleCapability")}),
    );
    schemas["RoleAccountsPage"] = object(
        &["rows", "total", "page", "page_size", "has_more"],
        json!({
            "rows":array("Account"),"total":{"type":"integer","minimum":0},
            "page":{"type":"integer","minimum":1},"page_size":{"type":"integer","minimum":1,"maximum":100},
            "has_more":{"type":"boolean"}
        }),
    );
    let paths = &mut document["paths"];
    paths["/permissions"]["get"] = operation(
        "consolePermissions",
        "读取当前账号的生效权限",
        &[],
        None,
        reference("ConsolePermissions"),
    );
    paths["/role-permissions"]["get"] = operation(
        "listRolePermissions",
        "读取用户角色授权及能力目录",
        &[],
        None,
        reference("ConsoleRolePermissions"),
    );
    paths["/role-permissions/{role}"]["put"] = operation(
        "updateRolePermissions",
        "更新用户角色启停和授权",
        &[&role, write],
        Some(object(
            &["enabled", "grants", "revision"],
            json!({"enabled":{"type":"boolean"},"grants":grants,"revision":revision}),
        )),
        reference("ConsoleRoleGrant"),
    );
    let role_accounts = vec![
        parameter(
            "role",
            "path",
            true,
            json!({"type":"string","enum":["admin","user"]}),
        ),
        parameter(
            "page",
            "query",
            false,
            json!({"type":"integer","minimum":1,"default":1}),
        ),
        parameter(
            "page_size",
            "query",
            false,
            json!({"type":"integer","minimum":1,"maximum":100,"default":10}),
        ),
        parameter(
            "keyword",
            "query",
            false,
            json!({"type":"string","maxLength":96}),
        ),
        parameter("enabled", "query", false, json!({"type":"boolean"})),
    ];
    let role_accounts_params: Vec<&Value> = role_accounts.iter().collect();
    paths["/roles/{role}/accounts"]["get"] = operation(
        "listRoleAccounts",
        "分页读取角色关联账号",
        &role_accounts_params,
        None,
        reference("RoleAccountsPage"),
    );
    let binding_role = parameter(
        "role",
        "path",
        true,
        json!({"type":"string","enum":["admin","user"]}),
    );
    let binding_username = parameter("username", "path", true, json!({"type":"string"}));
    paths["/roles/{role}/accounts/{username}"]["put"] = operation(
        "bindRoleAccount",
        "将未关联账号绑定到角色",
        &[&binding_role, &binding_username],
        Some(object(
            &["expected_revision"],
            json!({"expected_revision":{"type":"string"}}),
        )),
        reference("Account"),
    );
    for (path, method) in [
        ("/permissions", "get"),
        ("/role-permissions", "get"),
        ("/role-permissions/{role}", "put"),
        ("/roles/{role}/accounts", "get"),
        ("/roles/{role}/accounts/{username}", "put"),
    ] {
        paths[path][method]["security"] = json!([{"sessionCookie":[]}]);
    }
}

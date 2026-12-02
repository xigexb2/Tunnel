//! 浏览器角色授权的管理接口与生效授权契约。

use super::{array, object, operation, parameter, reference};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value, write: &Value, project: &Value) {
    let role = parameter(
        "role",
        "path",
        true,
        json!({"enum":["viewer","operator","maintainer"]}),
    );
    let grants = json!({"type":"array","items":{"type":"string"},"uniqueItems":true});
    let revision = json!({"type":"integer","minimum":0});
    let schemas = &mut document["components"]["schemas"];
    schemas["ConsolePermissions"] = object(
        &["role", "grants"],
        json!({"role":{"type":"string"},"grants":grants}),
    );
    schemas["ConsoleRoleGrant"] = object(
        &["role", "grants", "default_grants", "max_grants", "revision"],
        json!({"role":{"type":"string"},"grants":grants,"default_grants":grants,"max_grants":grants,"revision":revision}),
    );
    schemas["ConsoleCapability"] = object(
        &["key", "label", "group", "action"],
        json!({"key":{"type":"string"},"label":{"type":"string"},"group":{"type":"string"},"action":{"type":"boolean"},"page":{"type":"string"}}),
    );
    schemas["ConsoleRolePermissions"] = object(
        &["roles", "catalog"],
        json!({"roles":array("ConsoleRoleGrant"),"catalog":array("ConsoleCapability")}),
    );
    let paths = &mut document["paths"];
    paths["/permissions"]["get"] = operation(
        "consolePermissions",
        "读取当前管理空间的生效权限",
        &[project],
        None,
        reference("ConsolePermissions"),
    );
    paths["/role-permissions"]["get"] = operation(
        "listRolePermissions",
        "读取委派角色授权及能力目录",
        &[],
        None,
        reference("ConsoleRolePermissions"),
    );
    paths["/role-permissions/{role}"]["put"] = operation(
        "updateRolePermissions",
        "更新委派角色授权",
        &[&role, write],
        Some(object(
            &["grants", "revision"],
            json!({"grants":grants,"revision":revision}),
        )),
        reference("ConsoleRoleGrant"),
    );
    for (path, method) in [
        ("/permissions", "get"),
        ("/role-permissions", "get"),
        ("/role-permissions/{role}", "put"),
    ] {
        paths[path][method]["security"] = json!([{"sessionCookie":[]}]);
    }
}

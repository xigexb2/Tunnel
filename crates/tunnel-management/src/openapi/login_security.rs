//! 描述个人空间管理员的登录安全策略和防护记录操作。

use super::{array, object, operation, parameter, reference};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value, write: &Value) {
    let address = json!({"type":"string","description":"IPv4 或 IPv6 地址"});
    let ip = parameter("ip", "path", true, address.clone());
    let filter = parameter("ip", "query", false, address.clone());
    let keyword = parameter(
        "keyword",
        "query",
        false,
        json!({"type":"string","maxLength":256,"description":"按显示的 IP 地址检索，失败记录也可检索失败次数"}),
    );
    let page = parameter(
        "page",
        "query",
        false,
        json!({"type":"integer","minimum":1,"default":1}),
    );
    let page_size = parameter(
        "page_size",
        "query",
        false,
        json!({"type":"integer","minimum":1,"maximum":100,"default":10}),
    );
    let ok = object(&["ok"], json!({"ok":{"type":"boolean"}}));
    let duration = json!({"type":"integer","minimum":60,"maximum":31536000});
    let active = &mut document["paths"];
    active["/login-security/policy"] = json!({
        "get":admin("getLoginSecurityPolicy", "读取登录安全策略", &[], None, reference("LoginSecurityPolicy")),
        "patch":admin("updateLoginSecurityPolicy", "按版本更新登录安全策略", &[write], Some(reference("LoginSecurityPolicyUpdate")), reference("LoginSecurityPolicy"))
    });
    active["/login-security/attempts"] = json!({
        "get":admin("getLoginSecurityAttempts", "查询有效的 IP 登录失败记录", &[&filter,&keyword,&page,&page_size], None, paginated("LoginFailureSnapshot")),
        "delete":admin("clearLoginSecurityAttempts", "清除全部 IP 登录失败记录", &[write], None, ok.clone())
    });
    active["/login-security/attempts/{ip}"] = json!({
        "delete":admin("clearLoginSecurityAttempt", "清除指定 IP 的登录失败记录", &[write,&ip], None, ok.clone())
    });
    active["/login-security/bans"] = json!({
        "get":admin("getLoginSecurityBans", "查询有效的管理入口 IP 封禁", &[&filter,&keyword,&page,&page_size], None, paginated("LoginIpBan")),
        "delete":admin("clearLoginSecurityBans", "解除全部管理入口 IP 封禁", &[write], None, ok.clone())
    });
    active["/login-security/bans/{ip}"] = json!({
        "put":admin("updateLoginSecurityBan", "添加或调整管理入口 IP 封禁", &[write,&ip], Some(object(&["duration_seconds"],json!({"duration_seconds":duration.clone()}))), ok.clone()),
        "delete":admin("removeLoginSecurityBan", "解除指定的管理入口 IP 封禁", &[write,&ip], None, ok)
    });
    let schemas = &mut document["components"]["schemas"];
    schemas["LoginFailureSnapshot"] = object(
        &["ip", "failures", "last_failed_at", "expires_at"],
        json!({"ip":address.clone(),"failures":{"type":"integer","minimum":1},"last_failed_at":unix_seconds(),"expires_at":unix_seconds()}),
    );
    schemas["LoginIpBan"] = object(
        &["ip", "locked_at", "expires_at"],
        json!({"ip":address,"locked_at":unix_seconds(),"expires_at":unix_seconds()}),
    );
    let mut settings = json!({
        "captcha_after_failures":{"type":"integer","minimum":1,"maximum":99},
        "lock_after_failures":{"type":"integer","minimum":2,"maximum":100},
        "ip_lock_seconds":duration,
        "max_ip_locks":{"type":"integer","minimum":1,"maximum":100000},
        "password_min_bytes":{"type":"integer","minimum":12,"maximum":256},
        "password_max_bytes":{"type":"integer","minimum":12,"maximum":256},
        "require_uppercase":{"type":"boolean"},
        "require_lowercase":{"type":"boolean"},
        "require_digit":{"type":"boolean"},
        "require_symbol":{"type":"boolean"}
    });
    settings["revision"] = json!({"type":"string"});
    schemas["LoginSecurityPolicy"] = required_object(settings.clone());
    if let Some(properties) = settings.as_object_mut() {
        properties.remove("revision");
        properties.insert("expected_revision".into(), json!({"type":"string"}));
    }
    schemas["LoginSecurityPolicyUpdate"] = required_object(settings);
}

fn required_object(properties: Value) -> Value {
    let required: Vec<_> = properties
        .as_object()
        .into_iter()
        .flat_map(|map| map.keys())
        .collect();
    json!({"type":"object","required":required,"properties":properties})
}

fn admin(id: &str, title: &str, params: &[&Value], body: Option<Value>, result: Value) -> Value {
    let mut result = operation(id, title, params, body, result);
    result["security"] = json!([{"sessionCookie":[]}]);
    result["description"] = json!("只允许个人空间管理员操作。");
    result
}

fn paginated(item: &str) -> Value {
    object(
        &["items", "total", "page", "page_size"],
        json!({
            "items":array(item),"total":{"type":"integer"},"page":{"type":"integer"},"page_size":{"type":"integer"}
        }),
    )
}

fn unix_seconds() -> Value {
    json!({"type":"integer","description":"Unix 秒"})
}

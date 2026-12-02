//! 当前节点系统日志的查询、清理和运行设置。

use super::{array, object, operation, parameter, reference};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value, write: &Value) {
    let level = json!({"type":"string","enum":["debug","info","warn","error"]});
    let count = json!({"type":"integer","minimum":0});
    let timestamp = json!({"type":"integer","minimum":0,"description":"Unix 时间戳，单位为秒"});
    let from = parameter("from", "query", false, timestamp.clone());
    let to = parameter("to", "query", false, timestamp.clone());
    let level_filter = parameter("level", "query", false, level.clone());
    let component = parameter(
        "component",
        "query",
        false,
        json!({"type":"string","maxLength":64}),
    );
    let keyword = parameter(
        "keyword",
        "query",
        false,
        json!({"type":"string","maxLength":160}),
    );
    let page = parameter(
        "page",
        "query",
        false,
        json!({"type":"integer","minimum":1,"maximum":5000,"default":1}),
    );
    let page_size = parameter(
        "page_size",
        "query",
        false,
        json!({"type":"integer","minimum":1,"maximum":100,"default":10}),
    );

    let schemas = &mut document["components"]["schemas"];
    schemas["SystemLog"] = object(
        &["id", "occurred_at", "level", "component", "message"],
        json!({"id":count,"occurred_at":timestamp,"level":level,"component":{"type":"string"},"message":{"type":"string"}}),
    );
    schemas["SystemLogSettings"] = object(
        &[
            "level",
            "sample_initial",
            "sample_every",
            "retention_hours",
            "include_api_access",
        ],
        json!({
            "level":level,
            "sample_initial":{"type":"integer","minimum":0,"maximum":10000,"default":100},
            "sample_every":{"type":"integer","minimum":1,"maximum":10000,"default":1},
            "retention_hours":{"type":"integer","minimum":1,"maximum":720,"default":720},
            "include_api_access":{"type":"boolean","default":false}
        }),
    );
    schemas["SystemLogPage"] = object(
        &["items", "total", "page", "page_size", "stats", "settings"],
        json!({
            "items":array("SystemLog"),"total":count,"page":count,"page_size":count,
            "stats":object(&["capacity","stored","written","dropped"],json!({
                "capacity":count,"stored":count,"written":count,"dropped":count
            })),
            "settings":reference("SystemLogSettings")
        }),
    );

    let paths = &mut document["paths"];
    paths["/system-logs"]["get"] = operation(
        "listSystemLogs",
        "按条件查询当前节点的系统日志",
        &[
            &from,
            &to,
            &level_filter,
            &component,
            &keyword,
            &page,
            &page_size,
        ],
        None,
        reference("SystemLogPage"),
    );
    paths["/system-logs"]["delete"] = operation(
        "clearSystemLogs",
        "至少指定一项筛选条件并清理匹配的系统日志",
        &[write, &from, &to, &level_filter, &component, &keyword],
        None,
        object(&["deleted"], json!({"deleted":count})),
    );
    paths["/system-logs/settings"]["put"] = operation(
        "updateSystemLogSettings",
        "更新当前进程的控制台日志采集设置并立即生效",
        &[write],
        Some(reference("SystemLogSettings")),
        reference("SystemLogSettings"),
    );
    for (path, method) in [
        ("/system-logs", "get"),
        ("/system-logs", "delete"),
        ("/system-logs/settings", "put"),
    ] {
        paths[path][method]["security"] = json!([{"sessionCookie":[]}]);
    }
}

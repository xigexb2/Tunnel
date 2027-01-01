//! 审计、配置历史和设备日志的查询、分页与归档。

use super::super::{Access, array, object, parameter, path_uuid, reference, uuid_schema};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let integer = json!({"type":"integer","format":"int64"});
    let audit_category =
        json!({"type":"string","enum":["login","connection","operation","notification"]});
    let device = path_uuid("client");
    let mut download = Access::Read.operation(
        "downloadDeviceLogs",
        "下载设备当前保留的日志",
        std::slice::from_ref(&device),
        None,
        json!({}),
    );
    download["responses"]["200"] = json!({
        "description":"每行一个 DeviceLog 对象，按日志游标排序",
        "headers":{"Content-Disposition":{"schema":{"type":"string"}}},
        "content":{"application/x-ndjson":{"schema":{"type":"string"}}}
    });

    let paths = &mut document["paths"];
    let mut audit = Access::Read.operation(
        "listAuditHistory",
        "按类别和关键字分页查询审计事件",
        &[
            parameter("category", "query", true, audit_category.clone()),
            parameter("keyword_codes", "query", false, json!({"type":"string","maxLength":4096,"description":"与检索词匹配的界面标签编码，以逗号分隔"})),
            parameter("before", "query", false, integer.clone()),
            parameter("cursor", "query", false, uuid_schema()),
            parameter(
                "keyword",
                "query",
                false,
                json!({"type":"string","maxLength":384}),
            ),
            parameter(
                "endpoint",
                "query",
                false,
                json!({"type":"string","format":"uuid","maxLength":36,"description":"按 Endpoint 编号筛选。Endpoint CRUD 事件的 subject 字段保存该编号"}),
            ),
            crate::openapi::page_size_parameter(),
        ],
        None,
        object(
            &["rows", "has_more"],
            json!({"rows":array("AuditEvent"),"has_more":{"type":"boolean"}}),
        ),
    );
    audit["description"] = json!(
        "需要资源读取权限，系统管理员可查询全局审计。续页须同时传上一页末项的 happened_at 和 id，分别对应 before 和 cursor。"
    );
    paths["/history/audit"] = json!({"get":audit});
    paths["/history/configuration"] = json!({
        "get":Access::Read.operation("listConfigurationHistory","分页查询配置发布、回执及生效记录",&[
            parameter("kind","query",false,reference("ConfigurationResource")),
            parameter("resource","query",false,json!({"type":"string","maxLength":128})),
            parameter("endpoint","query",false,json!({"type":"string","format":"uuid","maxLength":36,"description":"按 Endpoint 编号筛选，同时限定资源类型为 endpoint"})),
            parameter("device","query",false,json!({"type":"string","maxLength":36})),
            parameter("operation_id","query",false,uuid_schema()),
            parameter("phase","query",false,reference("ConfigurationPhase")),
            parameter("keyword","query",false,json!({"type":"string","maxLength":384})),
            parameter("keyword_codes","query",false,json!({"type":"string","maxLength":4096,"description":"与检索词匹配的界面标签编码，以逗号分隔"})),
            parameter("page","query",false,json!({"type":"integer","minimum":1,"maximum":10000,"default":1})),
            crate::openapi::page_size_parameter()
        ],None,reference("ConfigurationHistoryPage"))
    });
    paths["/clients/{client}/logs"] = json!({
        "get":Access::Read.operation("listDeviceLogs","分页查询授权客户端的保留日志",&[
            device,
            parameter("page","query",false,json!({"type":"integer","minimum":1,"maximum":2000,"default":1})),
            crate::openapi::page_size_parameter(),
            parameter("keyword","query",false,json!({"type":"string","maxLength":384,"description":"事件编码、中文事件名称或级别，UTF-8 字节数最多 384"})),
            parameter("level","query",false,json!({"type":"string","enum":["info","warn","error"]})),
            parameter("after","query",false,json!({"type":"integer","format":"int64","minimum":0,"description":"向新记录续读，与 before 互斥"})),
            parameter("before","query",false,json!({"type":"integer","format":"int64","minimum":1,"description":"向旧记录翻页，与 after 互斥"})),
            parameter("limit","query",false,json!({"type":"integer","minimum":1,"maximum":200,"description":"游标模式批量大小，缺省时为 100"}))
        ],None,json!({"oneOf":[reference("DeviceLogHistory"),reference("DeviceLogsPage")]}))
    });
    paths["/clients/{client}/logs"]["get"]["description"] = json!(
        "默认按页读取保留日志。提供 after、before 或 limit 时使用游标模式，游标模式与分页及筛选参数互斥。"
    );
    paths["/clients/{client}/logs.jsonl"] = json!({"get":download});

    let schemas = &mut document["components"]["schemas"];
    schemas["AuditEvent"] = object(
        &[
            "happened_at",
            "id",
            "category",
            "owner",
            "subject",
            "source_addr",
            "action",
            "reason",
            "generation",
            "protocol_version",
        ],
        json!({
            "happened_at":integer,"id":uuid_schema(),"category":audit_category,"owner":{"type":"string"},"subject":{"type":"string"},
            "source_addr":{"type":"string"},"action":{"type":"string"},"reason":{"type":"string"},"generation":{"type":"string"},
            "protocol_version":{"type":"string"}
        }),
    );
    schemas["ConfigurationResource"] = json!({
        "enum":["mapping","visitor","device_runtime","native_group","public_route","endpoint"]
    });
    schemas["ConfigurationPhase"] = json!({
        "enum":["persisted","dispatched","prepared","committed","applied","platform_applied","failed","superseded"]
    });
    schemas["ConfigurationEvent"] = object(
        &[
            "operation_id",
            "owner",
            "kind",
            "resource",
            "device",
            "action",
            "revision",
            "phase",
            "session",
            "result",
            "at",
        ],
        json!({
            "operation_id":uuid_schema(),"owner":{"type":"string"},"kind":reference("ConfigurationResource"),"resource":{"type":"string"},
            "resource_name":{"type":["string","null"]},"device":{"type":"string"},"device_name":{"type":["string","null"]},
            "action":{"type":"string"},"revision":integer,"phase":reference("ConfigurationPhase"),
            "session":{"type":"string"},"result":{"type":"string"},"at":integer
        }),
    );
    schemas["ConfigurationHistoryPage"] = object(
        &["items", "total", "page", "page_size"],
        json!({
            "items":array("ConfigurationEvent"),"total":integer,"page":integer,"page_size":integer
        }),
    );
    schemas["DeviceLog"] = object(
        &[
            "cursor",
            "happened_at",
            "occurred_at",
            "event",
            "level",
            "dropped",
        ],
        json!({
            "cursor":integer,"happened_at":integer,"occurred_at":integer,"event":{"type":"string"},"level":{"type":"string"},"dropped":integer
        }),
    );
    schemas["DeviceLogsPage"] = object(
        &[
            "items",
            "oldest_cursor",
            "latest_cursor",
            "has_more",
            "retained_dropped",
            "pruned_since_after",
        ],
        json!({
            "items":array("DeviceLog"),"oldest_cursor":integer,"latest_cursor":integer,
            "has_more":{"type":"boolean"},"retained_dropped":integer,"pruned_since_after":reference("Decimal")
        }),
    );
    schemas["DeviceLogHistory"] = object(
        &["items", "total", "page", "page_size", "retained_dropped"],
        json!({
            "items":array("DeviceLog"),"total":integer,"page":integer,
            "page_size":integer,"retained_dropped":integer
        }),
    );
}

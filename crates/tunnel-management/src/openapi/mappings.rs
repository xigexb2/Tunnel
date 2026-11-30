//! 映射编辑、历史版本、批量变更及业务额度的管理契约。

use super::{Access, array, error, nullable, object, parameter, path_uuid, reference, uuid_schema};
use serde_json::{Value, json};
use tunnel_protocol::frame::MAX_UDP;

pub(super) fn register(document: &mut Value) {
    let path = [parameter(
        "path",
        "path",
        true,
        json!({
            "type":"string","description":"映射路径去掉开头的斜杠后，编码各路径分段"
        }),
    )];
    let id = [path_uuid("id")];
    let mut update = Access::Write.operation(
        "updateMapping",
        "更新当前映射",
        &path,
        Some(reference("MappingInput")),
        reference("Mapping"),
    );
    update["responses"]["422"] = error("映射未通过注册钩子");
    update["description"] = json!(
        "需要资源配置权限。正文 path 须与请求路径对应。已启用映射的变更可能等待设备确认，以返回的 config_state 为准。"
    );

    let mut rollback = Access::Write.operation(
        "rollbackMapping",
        "按版本回滚映射",
        &path,
        Some(object(
            &["expected_revision", "target_revision"],
            json!({
                "expected_revision":reference("Decimal"),"target_revision":reference("Decimal")
            }),
        )),
        reference("MappingChange"),
    );
    rollback["responses"]["202"] = json!({
        "description":"已保存回滚请求，等待网关及设备应用",
        "content":{"application/json":{"schema":reference("MappingChange")}}
    });
    rollback["responses"]["422"] = error("回滚目标未通过映射注册钩子");

    let paths = &mut document["paths"];
    paths["/mappings/{path}"]["put"] = update;
    paths["/mapping-versions/{path}"] = json!({
        "get":Access::Read.operation("listMappingVersions","查看映射历史版本及当前生效版本",&path,None,reference("MappingVersions"))
    });
    paths["/mapping-rollbacks/{path}"] = json!({"post":rollback});
    paths["/mapping-plan/preview"] = json!({
        "post":Access::Write.operation("previewMappingPlan","预览批量映射变更",&[],Some(object(
            &["mappings"],json!({"mappings":array("MappingInput")})
        )),reference("MappingPlanPreview"))
    });
    paths["/mapping-plan/apply"] = json!({
        "post":Access::Write.operation("applyMappingPlan","按预览基线应用批量映射变更",&[],Some(object(
            &["baseline","mappings"],json!({"baseline":{"type":"string"},"mappings":array("MappingInput")})
        )),object(&["entries"],json!({"entries":array("MappingPlanResult")})))
    });
    paths["/mapping-bandwidth/{path}"] = json!({
        "get":Access::Read.operation("mappingBandwidth","查看映射限速",&path,None,reference("MappingBandwidth")),
        "put":Access::Write.operation("setMappingBandwidth","设置映射及单连接双向限速",&path,Some(reference("MappingBandwidth")),reference("MappingBandwidth"))
    });
    paths["/devices/{id}/bandwidth"] = json!({
        "get":Access::Read.operation("deviceBandwidth","查看提供端默认单连接限速",&id,None,reference("DeviceBandwidth")),
        "put":Access::Write.operation("setDeviceBandwidth","设置提供端默认单连接限速",&id,Some(reference("DeviceBandwidth")),reference("DeviceBandwidth"))
    });
    paths["/mapping-quotas/{path}"] = json!({
        "get":Access::Read.operation("mappingQuota","查看映射流量限额和已预留字节",&path,None,reference("MappingQuota")),
        "put":Access::Write.operation("setMappingQuota","按版本调整映射流量限额",&path,Some(reference("MappingQuotaInput")),reference("MappingQuota"))
    });
    paths["/native-route-backends/{path}"] = json!({
        "get":Access::Read.operation("nativeRouteBackends","查看原生映射后端和健康检查",&path,None,reference("NativeRouteBackends")),
        "put":Access::Write.operation("setNativeRouteBackends","调整原生映射后端和健康检查",&path,Some(object(
            &["backends"],json!({
                "backends":{"type":"array","maxItems":7,"items":reference("RouteBackend")},
                "health_check":{"anyOf":[reference("RouteHealthCheck"),{"type":"null"}],"description":"省略则保留现有检查，显式 null 移除"}
            })
        )),reference("NativeRouteBackends"))
    });

    let schemas = &mut document["components"]["schemas"];
    version_schemas(schemas);
    limits_schemas(schemas);
}

fn version_schemas(schemas: &mut Value) {
    schemas["MappingVersion"] = object(
        &["revision", "operation_id", "action", "saved_at", "mapping"],
        json!({
            "revision":reference("Decimal"),"operation_id":{"anyOf":[uuid_schema(),{"type":"null"}]},
            "action":{"type":"string"},"saved_at":{"type":"integer","format":"int64"},"mapping":reference("MappingInput")
        }),
    );
    schemas["MappingVersions"] = object(
        &["desired_revision", "applied_revision", "items"],
        json!({
            "desired_revision":reference("Decimal"),"applied_revision":reference("Decimal"),"items":array("MappingVersion")
        }),
    );
    schemas["MappingPlanEntry"] = object(
        &[
            "desired",
            "previous",
            "action",
            "closes_sessions",
            "active_sessions",
            "access_may_expand",
            "protected",
            "capabilities",
            "errors",
        ],
        json!({
            "desired":reference("MappingInput"),"previous":{"anyOf":[reference("MappingInput"),{"type":"null"}]},
            "action":{"type":"string"},"closes_sessions":{"type":"boolean"},"active_sessions":{"type":"integer","minimum":0},
            "access_may_expand":{"type":"boolean"},"protected":{"type":"boolean"},"capabilities":{"type":"string"},
            "errors":{"type":"array","items":{"type":"string"}}
        }),
    );
    schemas["MappingPlanPreview"] = object(
        &["baseline", "valid", "entries", "capacity_error"],
        json!({
            "baseline":{"type":"string"},"valid":{"type":"boolean"},"entries":array("MappingPlanEntry"),
            "capacity_error":nullable("string")
        }),
    );
    schemas["MappingPlanResult"] = object(
        &["path", "status"],
        json!({
            "path":{"type":"string"},"status":{"enum":["applied","already_current","pending"]},
            "effective":{"type":"string"},"operation_id":{"anyOf":[uuid_schema(),{"type":"null"}]},
            "access_key":{"type":["string","null"],"readOnly":true,"description":"私有映射初次创建时返回"}
        }),
    );
    schemas["NativeRouteBackends"] = object(
        &["backends", "members", "health_check"],
        json!({
            "backends":array("RouteBackend"),"members":array("RouteMember"),
            "health_check":{"anyOf":[reference("RouteHealthCheck"),{"type":"null"}]},
            "operation_id":uuid_schema(),"configuration_revision":reference("Decimal"),
            "configuration_state":{"enum":["platform_applied","failed"]}
        }),
    );
}

fn limits_schemas(schemas: &mut Value) {
    schemas["ByteRate"] = object(
        &["bytes_per_second", "burst_bytes"],
        json!({
            "bytes_per_second":{"type":"integer","minimum":1,"maximum":(1u64 << 40)},
            "burst_bytes":{"type":"integer","minimum":MAX_UDP,"maximum":(16u64 << 20)}
        }),
    );
    let rate = json!({"anyOf":[reference("ByteRate"),{"type":"null"}]});
    schemas["DeviceBandwidth"] = object(&[], json!({"ingress":rate,"egress":rate}));
    schemas["MappingBandwidth"] = json!({"allOf":[reference("DeviceBandwidth"),object(&[],json!({
        "connection_ingress":rate,"connection_egress":rate
    }))]});
    let quota = json!({"anyOf":[reference("Decimal"),{"type":"null"}],"description":"null 或省略表示不限额"});
    schemas["MappingQuotaInput"] = object(
        &["revision"],
        json!({
            "ingress":quota,"egress":quota,"revision":reference("Decimal")
        }),
    );
    schemas["MappingQuota"] = json!({"allOf":[reference("MappingQuotaInput"),object(
        &["ingress","egress","ingress_reserved","egress_reserved","relay_after_ms"],json!({
            "ingress_reserved":reference("Decimal"),"egress_reserved":reference("Decimal"),
            "relay_after_ms":{"type":"integer","format":"int64","minimum":0}
        })
    )]});
}

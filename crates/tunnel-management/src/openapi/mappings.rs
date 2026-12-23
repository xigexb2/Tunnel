//! 映射编辑、历史版本、批量变更及业务额度的管理契约。

use super::{Access, array, error, nullable, object, parameter, path_uuid, reference, uuid_schema};
use serde_json::{Value, json};
use tunnel_protocol::frame::MAX_UDP;

mod activity;

pub(super) fn register(document: &mut Value) {
    activity::register(document);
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
    if let Some(parameters) = update["parameters"].as_array_mut() {
        parameters.push(parameter(
            "expected_revision",
            "query",
            false,
            reference("Decimal"),
        ));
    }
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
    if let Some(parameters) = paths["/mappings/{path}"]["delete"]["parameters"].as_array_mut() {
        parameters.extend([
            parameter("expected_revision", "query", false, reference("Decimal")),
            parameter(
                "expected_applied_revision",
                "query",
                false,
                reference("Decimal"),
            ),
        ]);
    }
    paths["/mapping-versions/{path}"] = json!({
        "get":Access::Read.operation("listMappingVersions","查看映射历史版本及当前生效版本",&path,None,reference("MappingVersions"))
    });
    paths["/mapping-rollbacks/{path}"] = json!({"post":rollback});
    paths["/mapping-actions/batch"] = json!({
        "post":Access::Write.operation(
            "batchToggleMappings","按各自版本批量启停映射",&[],
            Some(object(&["enabled","mappings"],json!({
                "enabled":{"type":"boolean"},"disable_mode":{"type":"string","enum":["force","drain"]},
                "drain_seconds":{"type":"integer","minimum":1,"maximum":300},
                "mappings":{
                    "type":"array","minItems":1,"maxItems":crate::mappings::batch::MAX_BATCH,
                    "items":object(&["path","expected_revision"],json!({
                        "path":{"type":"string"},"expected_revision":reference("Decimal")
                    }))
                }
            }))),
            object(&["items"],json!({"items":array("MappingBatchResult")}))
        )
    });
    paths["/mapping-actions/delete-preview/{path}"] = json!({
        "get":Access::Read.operation("previewMappingDelete","查看删除映射的版本和会话影响，需要资源配置权限",
            &path,None,reference("MappingDeletePreview"))
    });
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
    paths["/clients/{id}/bandwidth"] = json!({
        "get":Access::Read.operation("deviceBandwidth","查看提供端默认单连接限速",&id,None,reference("DeviceBandwidth")),
        "put":Access::Write.operation("setDeviceBandwidth","设置提供端默认单连接限速",&id,Some(reference("DeviceBandwidth")),reference("DeviceBandwidth"))
    });
    paths["/mapping-quotas/{path}"] = json!({
        "get":Access::Read.operation("mappingQuota","查看映射流量限额和已预留字节",&path,None,reference("MappingQuota")),
        "put":Access::Write.operation("setMappingQuota","按版本调整映射流量限额",&path,Some(reference("MappingQuotaInput")),reference("MappingQuota"))
    });
    paths["/mapping-connection-quotas/{path}"] = json!({
        "get":Access::Read.operation("mappingConnectionQuota","查看映射并发连接和来源配额",&path,None,reference("ConnectionQuotaPolicy")),
        "put":Access::Write.operation("setMappingConnectionQuota","按版本调整映射并发连接和来源配额",&path,Some(reference("ConnectionQuotaPolicy")),reference("ConnectionQuotaPolicy"))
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
    paths["/native-route-failover/{path}"] = json!({
        "get":Access::Read.operation("nativeRouteFailover","查看原生映射主备故障转移策略",&path,None,reference("NativeRouteFailover")),
        "put":Access::Write.operation("setNativeRouteFailover","设置原生映射主备故障转移策略",&path,Some(reference("NativeRouteFailoverInput")),reference("NativeRouteFailover"))
    });

    let schemas = &mut document["components"]["schemas"];
    version_schemas(schemas);
    limits_schemas(schemas);
}

fn version_schemas(schemas: &mut Value) {
    schemas["MappingDeletePreview"] = object(
        &[
            "path",
            "label",
            "kind",
            "port",
            "listening",
            "active_sessions",
            "visitor_entries",
            "expected_revision",
            "expected_applied_revision",
        ],
        json!({
            "path":{"type":"string"},"label":{"type":"string"},"kind":{"type":"string"},
            "port":nullable("integer"),"listening":{"type":"boolean"},
            "active_sessions":{"type":"integer","minimum":0},"visitor_entries":{"type":"integer","minimum":0},
            "expected_revision":reference("Decimal"),"expected_applied_revision":reference("Decimal")
        }),
    );
    schemas["MappingBatchResult"] = object(
        &["path", "status"],
        json!({
            "path":{"type":"string"},"status":{"enum":["applied","pending","failed"]},
            "operation_id":{"anyOf":[uuid_schema(),{"type":"null"}]},"drain_until":nullable("integer"),
            "status_code":{"type":"integer","minimum":400,"maximum":599},
            "error":{"type":"string"}
        }),
    );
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
    schemas["NativeRouteFailoverInput"] = object(
        &["threshold", "cooldown_secs", "members", "revision"],
        json!({
            "threshold":{"type":"integer","minimum":1,"maximum":100},
            "cooldown_secs":{"type":"integer","minimum":1,"maximum":86400},
            "members":{"type":"array","maxItems":8,"items":reference("RouteFailoverMember")},
            "revision":reference("Decimal")
        }),
    );
    schemas["NativeRouteFailover"] = reference("NativeRouteFailoverInput");
    schemas["RouteFailoverMember"] = object(
        &["provider", "target", "role", "priority", "weight"],
        json!({
            "provider":{"type":"string"},"target":{"type":"string"},
            "role":{"enum":["primary","standby","backup"]},
            "priority":{"type":"integer","minimum":0,"maximum":65535},
            "weight":{"type":"integer","minimum":1,"maximum":65535}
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
    schemas["ConnectionQuotaPolicy"] = object(
        &[
            "max_connections",
            "max_sources",
            "aggregate_ipv6_64",
            "revision",
        ],
        json!({
            "max_connections":{"type":"integer","minimum":1,"maximum":1000000},
            "max_sources":{"type":"integer","minimum":1,"maximum":1000000},
            "aggregate_ipv6_64":{"type":"boolean"},
            "revision":reference("Decimal")
        }),
    );
}

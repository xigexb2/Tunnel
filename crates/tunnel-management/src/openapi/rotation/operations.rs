//! 统一轮换发起、实际状态查询、动作和策略契约。

use super::super::{
    Access, nullable, object, parameter, path_uuid, reference, success, uuid_schema,
};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let resource = json!({"type":"string","enum":["device","gateway_leaf","pki_trust","wrapping_key","transport_token"]});
    let rows = [
        path_uuid("id"),
        parameter("resource", "query", true, resource.clone()),
        parameter("device_id", "query", false, uuid_schema()),
    ];
    let paths = &mut document["paths"];
    paths["/rotation-operations"] = json!({"post": success(Access::Write.operation(
        "startRotationOperation", "发起轮换。设备轮换按资源授权，平台证书与密钥轮换需要系统管理员登录会话", &[], Some(reference("StartRotationOperation")), reference("OperationId"),
    ), "202", "轮换操作已受理")});
    paths["/rotation-operations/{id}"] = json!({"get": Access::Read.operation(
        "rotationOperation", "读取已授权资源的轮换操作与实际代次", &rows, None, reference("ScopedRotationOperation"),
    )});
    let mut action = Access::Write.operation(
        "rotationOperationAction",
        "取消或重试轮换。平台轮换需要系统管理员登录会话",
        &rows,
        Some(reference("ChangeRotationOperation")),
        reference("OperationId"),
    );
    action["responses"]["202"] = json!({"description":"重试已受理","content":{"application/json":{"schema":reference("OperationId")}}});
    paths["/rotation-operations/{id}/actions"] = json!({"post": action});
    paths["/rotation-policies/{resource}"] = json!({"patch": Access::Write.operation(
        "updateRotationPolicy", "按版本修改轮换策略。网关策略需要系统管理员登录会话",
        &[parameter("resource", "path", true, json!({"type":"string","enum":["device","gateway_leaf"]}))],
        Some(reference("UpdateScopedRotationPolicy")),
        json!({"oneOf":[reference("DeviceRotationPolicy"),reference("GatewayRotationPolicy")]}),
    )});

    let key = json!({"type":"string","pattern":"^[A-Za-z0-9_-]{8,80}$"});
    let confirmed = json!({"type":"boolean","default":false});
    let schemas = &mut document["components"]["schemas"];
    schemas["StartRotationOperation"] = object(
        &[
            "resource",
            "action",
            "expected_generation",
            "idempotency_key",
        ],
        json!({
            "resource":resource, "device_id":uuid_schema(), "action":{"type":"string"},
            "expected_generation":{"type":"string"}, "idempotency_key":key,
            "confirmed":confirmed
        }),
    );
    schemas["ChangeRotationOperation"] = object(
        &["action"],
        json!({
            "action":{"type":"string","enum":["retry","cancel"]}, "idempotency_key":key,
            "confirmed":confirmed
        }),
    );
    schemas["UpdateScopedRotationPolicy"] = object(
        &["enabled", "interval_seconds", "expected_version"],
        json!({
            "device_id":uuid_schema(), "enabled":{"type":"boolean"}, "interval_seconds":{"type":"integer"},
            "expected_version":{"type":"integer"}
        }),
    );
    schemas["ScopedRotationOperation"] = object(
        &[
            "id",
            "resource",
            "device_id",
            "status",
            "source",
            "updated_at",
            "expected_generation",
            "target_generation",
            "active_generation",
            "error",
            "result_code",
            "can_cancel",
            "can_retry",
            "detail",
        ],
        json!({
            "id":uuid_schema(), "resource":resource, "device_id":nullable("string"), "status":{"type":"string"},
            "source":{"type":"string","enum":["manual","automatic","device_key"]}, "updated_at":{"type":"integer"},
            "expected_generation":{"type":"string"}, "target_generation":nullable("string"),
            "active_generation":nullable("string"), "error":nullable("string"), "result_code":nullable("string"),
            "can_cancel":{"type":"boolean"}, "can_retry":{"type":"boolean"}, "detail":{"type":"object"}
        }),
    );
}

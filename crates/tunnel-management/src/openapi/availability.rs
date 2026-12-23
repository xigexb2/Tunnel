//! 可用性时间线查询的 OpenAPI 描述。

use super::{Access, parameter, reference};
use serde_json::{Value, json};

pub(super) fn schemas(schemas: &mut Value) {
    schemas["AvailabilityTimeline"] = json!({"type":"object","required":["path","status","availability_percent","samples","incidents"],"properties":{
        "path":{"type":"string"},"status":{"type":"string"},"availability_percent":{"type":"number"},
        "samples":{"type":"array","items":{"type":"object"}},"incidents":{"type":"array","items":{"type":"object"}}
    }});
}

pub(super) fn register(document: &mut Value) {
    let path = [parameter("path", "path", true, json!({"type":"string"}))];
    document["paths"]["/availability/{path}"] = json!({
        "get": Access::Read.operation("getAvailabilityTimeline", "读取映射可用性和故障时间线", &path, None, reference("AvailabilityTimeline"))
    });
}

//! WAF 策略接口的 OpenAPI 描述。

use super::{Access, object, operation, reference};
use serde_json::{Value, json};

pub(super) fn schemas(schemas: &mut Value) {
    schemas["WafPolicy"] = object(
        &["mode", "limits", "seclang"],
        json!({
            "enabled":{"type":"boolean"},
            "worker":{"type":"boolean"},
            "mode":{"enum":["Detect","Block"]},
            "limits":{"type":"object"},
            "seclang":{"type":"string","maxLength":16777216}
        }),
    );
}

pub(super) fn register(document: &mut Value) {
    document["paths"]["/waf/policy"] = json!({
        "get": operation("getWafPolicy", "读取 WAF 策略", &[], None, reference("WafPolicy")),
        "put": Access::Write.operation("setWafPolicy", "更新 WAF 策略", &[], Some(reference("WafPolicy")), reference("WafPolicy"))
    });
}

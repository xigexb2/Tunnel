//! WAF 规则库接口的 OpenAPI 描述。

use super::{Access, object, operation, reference};
use serde_json::{Value, json};

pub(super) fn schemas(schemas: &mut Value) {
    schemas["WafPolicy"] = object(
        &["enabled"],
        json!({
            "enabled":{"type":"boolean","default":false},
            "management_enabled":{"type":"boolean","default":false},
            "mode":{"enum":["Detect","Block"]},
            "limits":{"type":"object"},
            "seclang":{"type":"string","maxLength":16777216,"description":"兼容入口，仅替换 legacy 全局规则。其他作用域规则请使用 /waf/catalog。"}
        }),
    );
    schemas["WafPolicyInput"] = object(
        &["mode", "limits", "seclang"],
        json!({
            "enabled":{"type":"boolean","default":false,"description":"公网入口的全局规则作用域开关，默认关闭。客户端或单业务开关仍需单独开启。"},
            "management_enabled":{"type":"boolean","default":false,"description":"是否检查 Tunnel 管理 TCP Web，默认关闭。设备初始领证 HTTP/3 不在此作用域。"},
            "mode":{"enum":["Detect","Block"]},
            "limits":{"type":"object"},
            "seclang":{"type":"string","maxLength":16777216,"description":"兼容入口，仅替换 legacy 全局规则。其他作用域规则请使用 /waf/catalog。"}
        }),
    );
    schemas["WafScope"] = json!({
        "oneOf":[
            {"type":"object","required":["kind"],"properties":{"kind":{"const":"global"}}},
            {"type":"object","required":["kind","target"],"properties":{"kind":{"const":"client"},"target":{"type":"string","maxLength":128}}},
            {"type":"object","required":["kind","target"],"properties":{"kind":{"const":"mapping"},"target":{"type":"string","maxLength":128}}},
            {"type":"object","required":["kind"],"properties":{"kind":{"const":"management"}}}
        ]
    });
    schemas["WafRule"] = object(
        &["id", "name", "seclang"],
        json!({
            "id":{"type":"string","minLength":1,"maxLength":128},
            "name":{"type":"string","minLength":1,"maxLength":160},
            "enabled":{"type":"boolean","default":true},
            "seclang":{"type":"string","maxLength":4194304}
        }),
    );
    schemas["WafBinding"] = object(
        &["rule_id", "scope"],
        json!({
            "rule_id":{"type":"string","minLength":1,"maxLength":128},
            "scope":reference("WafScope"),
            "enabled":{"type":"boolean","default":true}
        }),
    );
    schemas["WafCatalog"] = object(
        &[
            "enabled",
            "management_enabled",
            "mode",
            "limits",
            "rules",
            "bindings",
            "clients",
        ],
        json!({
            "enabled":{"type":"boolean","default":false},
            "management_enabled":{"type":"boolean","default":false,"description":"是否检查 Tunnel 管理 TCP Web，设备初始领证 HTTP/3 不在此作用域。"},
            "mode":{"enum":["Detect","Block"]},
            "limits":{"type":"object"},
            "rules":{"type":"array","maxItems":512,"items":reference("WafRule")},
            "bindings":{"type":"array","maxItems":4096,"items":reference("WafBinding")},
            "clients":{"type":"object","additionalProperties":{"type":"boolean"},"maxProperties":2048},
            "legacy_route_fallback":{"type":"boolean","description":"仅用于兼容 0.0.6 旧全局策略，新的规则库配置应保持 false。"}
        }),
    );
}

pub(super) fn register(document: &mut Value) {
    document["paths"]["/waf/policy"] = json!({
        "get": operation("getWafPolicy", "读取 WAF 策略", &[], None, reference("WafPolicy")),
        "put": Access::Write.operation("setWafPolicy", "更新 WAF 策略", &[], Some(reference("WafPolicyInput")), reference("WafPolicy"))
    });
    document["paths"]["/waf/catalog"] = json!({
        "get": operation("getWafCatalog", "读取 WAF 规则库", &[], None, reference("WafCatalog")),
        "put": Access::Write.operation("setWafCatalog", "替换 WAF 规则库和作用域关联", &[], Some(reference("WafCatalog")), reference("WafCatalog"))
    });
}

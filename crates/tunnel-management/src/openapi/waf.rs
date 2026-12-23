//! WAF 规则库接口的 OpenAPI 描述。

use super::{Access, object, reference};
use serde_json::{Value, json};

pub(super) fn schemas(schemas: &mut Value) {
    schemas["WafPolicy"] = object(
        &["enabled"],
        json!({
            "enabled":{"type":"boolean","default":false,"description":"公网 HTTP 入口的全局规则作用域开关。新规则库默认关闭，读取结果反映当前实际值。"},
            "management_enabled":{"type":"boolean","default":false,"description":"是否检查 Tunnel 管理 TCP Web，默认关闭。设备初始领证 HTTP/3 不在此作用域。"},
            "mode":{"enum":["Detect","Block"],"description":"规则命中后的处理模式。Detect 记录命中并继续请求，Block 拒绝命中请求。"},
            "limits":{"type":"object","description":"所有已启用作用域共用的请求头、请求体和处理时限预算。"},
            "seclang":{"type":"string","maxLength":16777216,"description":"兼容入口，仅替换 legacy 全局规则。其他作用域规则请使用 /waf/catalog。"}
        }),
    );
    schemas["WafPolicyInput"] = object(
        &["mode", "limits", "seclang"],
        json!({
            "enabled":{"type":["boolean","null"],"description":"公网 HTTP 入口的全局规则作用域开关。省略或传 null 时保留当前值，新建规则库的默认值为 false。客户端或单业务开关仍需单独开启。"},
            "management_enabled":{"type":["boolean","null"],"description":"是否检查 Tunnel 管理 TCP Web。省略或传 null 时保留当前值，新建规则库的默认值为 false。设备初始领证 HTTP/3 不在此作用域。"},
            "mode":{"enum":["Detect","Block"],"description":"规则命中后的处理模式。"},
            "limits":{"type":"object","description":"所有已启用作用域共用的请求头、请求体和处理时限预算。"},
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
            "seclang":{"type":"string","minLength":1,"maxLength":4194304,"description":"不能为空的 SecLang 规则文本。"}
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
            "enabled":{"type":"boolean","default":false,"description":"公网 HTTP 入口的全局规则作用域开关，新规则库默认关闭。"},
            "management_enabled":{"type":"boolean","default":false,"description":"是否检查 Tunnel 管理 TCP Web，设备初始领证 HTTP/3 不在此作用域。"},
            "mode":{"enum":["Detect","Block"],"description":"规则命中后的处理模式。"},
            "limits":{"type":"object","description":"所有已启用作用域共用的请求头、请求体和处理时限预算。"},
            "rules":{"type":"array","maxItems":512,"items":reference("WafRule"),"description":"独立的 SecLang 规则文本。"},
            "bindings":{"type":"array","maxItems":4096,"items":reference("WafBinding"),"description":"将规则绑定到 global、client、mapping 或 management 作用域。"},
            "clients":{"type":"object","additionalProperties":{"type":"boolean"},"maxProperties":2048,"description":"客户端 provider ID 到开关的映射。未列出的客户端默认关闭。"},
            "legacy_route_fallback":{"type":"boolean","description":"仅用于兼容 0.0.6 旧全局策略。迁移后缺少客户端开关时继承旧全局启用状态，新配置应保持 false。"}
        }),
    );
}

pub(super) fn register(document: &mut Value) {
    document["paths"]["/waf/policy"] = json!({
        "get": Access::Read.operation("getWafPolicy", "读取 WAF 策略", &[], None, reference("WafPolicy")),
        "put": Access::AdminWrite.operation("setWafPolicy", "更新 WAF 策略", &[], Some(reference("WafPolicyInput")), reference("WafPolicy"))
    });
    document["paths"]["/waf/catalog"] = json!({
        "get": Access::AdminRead.operation("getWafCatalog", "读取 WAF 规则库", &[], None, reference("WafCatalog")),
        "put": Access::AdminWrite.operation("setWafCatalog", "替换 WAF 规则库和作用域关联", &[], Some(reference("WafCatalog")), reference("WafCatalog"))
    });
}

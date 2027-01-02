//! WAF 规则库接口的 OpenAPI 描述。

use super::{Access, object, path_uuid, reference};
use serde_json::{Value, json};

pub(super) fn schemas(schemas: &mut Value) {
    let limits = json!({
        "type":"object",
        "required":["max_header_bytes","max_body_bytes","request_timeout_ms"],
        "properties":{
            "max_header_bytes":{"type":"integer","minimum":1024,"maximum":1048576,"description":"请求和响应头总预算，单位为字节。"},
            "max_body_bytes":{"type":"integer","minimum":1,"maximum":67108864,"description":"请求和有限响应体预算，单位为字节。"},
            "request_timeout_ms":{"type":"integer","minimum":100,"maximum":120000,"description":"单次 WAF 事务总预算，单位为毫秒。"}
        }
    });
    schemas["WafPolicy"] = object(
        &["enabled"],
        json!({
            "enabled":{"type":"boolean","default":false,"description":"公网 HTTP 入口的全局规则作用域开关。新规则库默认关闭，读取结果反映当前实际值。"},
            "management_enabled":{"type":"boolean","default":false,"description":"是否检查 Tunnel 管理 TCP Web，默认关闭。设备初始领证 HTTP/3 不在此作用域。"},
            "mode":{"enum":["Detect","Block"],"description":"规则命中后的处理模式。Detect 记录命中并继续请求，Block 拒绝命中请求。"},
            "limits":limits.clone(),
            "seclang":{"type":"string","maxLength":4194304,"description":"兼容入口，仅替换 legacy 全局规则。其他作用域规则请使用 /waf/catalog。单条规则上限为 4 MiB。"}
        }),
    );
    schemas["WafPolicyInput"] = object(
        &["mode", "limits", "seclang"],
        json!({
            "enabled":{"type":["boolean","null"],"description":"公网 HTTP 入口的全局规则作用域开关。省略或传 null 时保留当前值，新建规则库的默认值为 false。客户端或单业务开关仍需单独开启。"},
            "management_enabled":{"type":["boolean","null"],"description":"是否检查 Tunnel 管理 TCP Web。省略或传 null 时保留当前值，新建规则库的默认值为 false。设备初始领证 HTTP/3 不在此作用域。"},
            "mode":{"enum":["Detect","Block"],"description":"规则命中后的处理模式。"},
            "limits":limits.clone(),
            "seclang":{"type":"string","maxLength":4194304,"description":"兼容入口，仅替换 legacy 全局规则。其他作用域规则请使用 /waf/catalog。单条规则上限为 4 MiB。"}
        }),
    );
    schemas["WafScope"] = json!({
        "oneOf":[
            {"type":"object","required":["kind"],"properties":{"kind":{"const":"global"}}},
            {"type":"object","required":["kind","target"],"properties":{"kind":{"const":"client"},"target":{"type":"string","maxLength":128}}},
            {"type":"object","required":["kind","target"],"properties":{"kind":{"const":"endpoint"},"target":{"type":"string","maxLength":128}}},
            {"type":"object","required":["kind","target"],"properties":{"kind":{"const":"mapping"},"target":{"type":"string","maxLength":128}}},
            {"type":"object","required":["kind"],"properties":{"kind":{"const":"management"}}}
        ]
    });
    schemas["WafRule"] = object(
        &["id", "name", "seclang"],
        json!({
            "id":{"type":"string","minLength":1,"maxLength":128,"description":"规则标识必须唯一。__legacy_global__ 为旧版兼容入口保留标识，不能用于新规则。"},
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
            "endpoints",
        ],
        json!({
            "enabled":{"type":"boolean","default":false,"description":"公网 HTTP 入口的全局规则作用域开关，新规则库默认关闭。"},
            "management_enabled":{"type":"boolean","default":false,"description":"是否检查 Tunnel 管理 TCP Web，设备初始领证 HTTP/3 不在此作用域。"},
            "mode":{"enum":["Detect","Block"],"description":"规则命中后的处理模式。"},
            "limits":limits,
            "rules":{"type":"array","maxItems":512,"items":reference("WafRule"),"description":"独立的 SecLang 规则文本。"},
            "bindings":{"type":"array","maxItems":4096,"items":reference("WafBinding"),"description":"将规则绑定到 global、client、endpoint、mapping 或 management 作用域。"},
            "clients":{"type":"object","additionalProperties":{"type":"boolean"},"maxProperties":2048,"description":"客户端开关快照。未列出的客户端默认关闭。保存规则库时保留当前开关，请通过单客户端接口修改。"},
            "endpoints":{"type":"object","additionalProperties":{"type":"boolean"},"maxProperties":256,"description":"Endpoint 入口层开关快照。未列出的 Endpoint 默认关闭。保存规则库时保留当前开关，请通过单 Endpoint 接口修改。"},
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
    document["paths"]["/waf/clients"] = json!({
        "get": Access::AdminRead.operation("getWafClients", "读取 WAF 可关联的全部客户端选项", &[], None, json!({
            "type":"object",
            "required":["clients","truncated"],
            "properties":{
                "clients":{"type":"array","maxItems":2048,"items":reference("Client")},
                "truncated":{"type":"boolean"}
            }
        }))
    });
    document["paths"]["/waf/endpoints"] = json!({
        "get": Access::AdminRead.operation("getWafEndpoints", "读取 WAF 可关联的 Endpoint 选项", &[], None, json!({
            "type":"object",
            "required":["endpoints"],
            "properties":{"endpoints":{"type":"array","maxItems":256,"items":{"type":"object","required":["id","name","address","enabled"],"properties":{
                "id":{"type":"string"},"name":{"type":"string"},"address":{"type":"string"},"enabled":{"type":"boolean"}
            }}}}
        }))
    });
    let toggle = object(&["enabled"], json!({"enabled":{"type":"boolean"}}));
    document["paths"]["/waf/clients/{id}"] = json!({
        "get": Access::AdminRead.operation("getClientWaf", "读取客户端 WAF 开关", &[path_uuid("id")], None, toggle.clone()),
        "put": Access::AdminWrite.operation("setClientWaf", "修改单个客户端 WAF 开关", &[path_uuid("id")],
            Some(object(&["enabled","expected_enabled"], json!({
                "enabled":{"type":"boolean"},"expected_enabled":{"type":"boolean","description":"上次读取的客户端开关值。"}
            }))), toggle.clone())
    });
    document["paths"]["/waf/endpoints/{id}"] = json!({
        "get": Access::AdminRead.operation("getEndpointWaf", "读取 Endpoint WAF 开关", &[path_uuid("id")], None, toggle.clone()),
        "put": Access::AdminWrite.operation("setEndpointWaf", "修改单个 Endpoint WAF 开关", &[path_uuid("id")],
            Some(object(&["enabled","expected_enabled"], json!({
                "enabled":{"type":"boolean"},"expected_enabled":{"type":"boolean","description":"上次读取的 Endpoint 开关值。"}
            }))), toggle)
    });
    document["paths"]["/waf/routes"] = json!({
        "get": Access::AdminRead.operation("getWafRoutes", "读取 WAF 可关联的公网业务选项", &[], None, json!({
            "type":"object",
            "required":["routes"],
            "properties":{"routes":{"type":"array","maxItems":4096,"items":{"type":"object","required":["id","owner","label","host","kind","provider","enabled"],"properties":{
                "id":{"type":"string"},"owner":{"type":"string"},"label":{"type":"string"},"host":{"type":"string"},"kind":{"type":"string"},"provider":{"type":"string"},"enabled":{"type":"boolean"},"waf_enabled":{"type":["boolean","null"]}
            }}},"truncated":{"type":"boolean"}}
        }))
    });
}

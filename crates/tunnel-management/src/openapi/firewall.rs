//! SPA、Guard 和 nftables 规则接口的 OpenAPI 描述。

use super::{Access, object, operation, reference};
use serde_json::{Value, json};

pub(super) fn schemas(schemas: &mut Value) {
    schemas["FirewallKnock"] = json!({"type":"object","required":["service","issued_at","nonce","proof"],"properties":{
        "service":{"type":"string"},"issued_at":{"type":"integer"},"nonce":{"type":"string"},"proof":{"type":"string"}
    }});
    schemas["GuardRequest"] = json!({"type":"object","required":["rule","source"],"properties":{
        "rule":{"type":"object"},"source":{"type":"string","format":"ipv4"},"aggregate_ipv6_64":{"type":"boolean"}
    }});
    schemas["NftablesPolicy"] = json!({"type":"object","required":["table","chain","ports","lease_seconds"],"properties":{
        "table":{"type":"string"},"chain":{"type":"string"},"ports":{"type":"array","items":{"type":"integer"}},"lease_seconds":{"type":"integer"}
    }});
}

pub(super) fn register(document: &mut Value) {
    document["paths"]["/firewall/knock/issue"] = json!({
        "post": Access::Write.operation("issueFirewallKnock", "签发一次性 SPA 敲门票据", &[], None, reference("FirewallKnock"))
    });
    document["paths"]["/firewall/knock/verify"] = json!({
        "post": operation("verifyFirewallKnock", "验证一次性 SPA 敲门票据并返回外部规则落地信息", &[], Some(reference("FirewallKnock")), object(&["allowed", "enforcement", "source", "expires_at", "lease_ms"], json!({"allowed":{"type":"boolean"},"enforcement":{"type":"string","enum":["external_nftables"]},"source":{"type":"string"},"expires_at":{"type":"integer"},"lease_ms":{"type":"integer"}})))
    });
    document["paths"]["/firewall/guard"] = json!({
        "post": Access::Write.operation("inspectGuard", "执行 Guard 来源决策", &[], Some(reference("GuardRequest")), json!({"type":"object"}))
    });
    document["paths"]["/firewall/nftables/render"] = json!({
        "post": Access::Write.operation("renderNftables", "生成隔离 nftables 规则脚本", &[], Some(object(&["policy"], json!({"policy":reference("NftablesPolicy")}))), json!({"type":"object"}))
    });
}

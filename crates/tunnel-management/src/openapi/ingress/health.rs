//! 描述原生映射和公网路由的主动健康检查及各成员运行状态。
//!
//! 创建时间：2026-12-15T17:20:43+08:00
//! 版本：0.0.3
//! 作者：xigexb

use super::{nullable, object};
use serde_json::{Value, json};

pub(super) fn register(schemas: &mut Value) {
    let mut check = object(
        &[
            "kind",
            "interval_seconds",
            "timeout_seconds",
            "failure_threshold",
        ],
        json!({
            "kind":{"enum":["tcp","udp","tls","http","https","ws","wss"]},
            "interval_seconds":{"type":"integer","minimum":1,"maximum":3600},
            "timeout_seconds":{"type":"integer","minimum":1,"maximum":30,"description":"不得超过检查间隔。"},
            "failure_threshold":{"type":"integer","minimum":1,"maximum":20},
            "recovery_threshold":{"type":"integer","minimum":1,"maximum":20,"default":1,
                "description":"故障后须连续成功指定次数才恢复，达到阈值前状态仍为 unhealthy，原因为 recovering。"},
            "max_latency_ms":{"type":["integer","null"],"minimum":1,"maximum":30000,
                "description":"适用于全部检查，不能超过 timeout_seconds × 1000。超出时记为 response_too_slow。"},
            "method":{"enum":["GET","HEAD",null],"description":"仅 HTTP/HTTPS 支持，默认 GET。HEAD 只检查响应头和状态码。"},
            "body_contains":body_match("响应正文必须包含的文本，不能包含禁用文本。"),
            "body_not_contains":body_match("响应正文中禁止出现的文本。"),
            "path":{"type":["string","null"],"maxLength":512,
                "description":"HTTP 和 WebSocket 请求的源站绝对路径，缺省为 /。"},
            "headers":{"type":"object","maxProperties":24,"additionalProperties":{"type":"string","maxLength":1024},
                "description":"探测请求头的名称和值总计不超过 8192 字节，禁止覆盖连接控制、认证及来源等保留字段。"},
            "expected_statuses":{"type":"array","uniqueItems":true,"maxItems":32,
                "items":{"type":"integer","minimum":100,"maximum":599},
                "description":"仅 HTTP/HTTPS 支持指定状态码。空列表接受 200–399，WS/WSS 固定验证 101 升级握手。"},
            "udp_payload_hex":datagram("发送的十六进制报文，留空发送空数据报。"),
            "udp_expect_hex":datagram("期望的十六进制回包，留空接受任意回包。"),
            "server_name":{"type":["string","null"],"format":"hostname","maxLength":253,
                "description":"仅 TLS、HTTPS、WSS 可指定证书校验名和 SNI，使用 DNS 名称，不改变目标地址。"}
        }),
    );
    check["description"] = json!(concat!(
        "按目标协议选择检查，UDP 目标仅支持 UDP，其余目标支持其他六种方式。适用于直连和客户端转发。",
        "无对应配置编辑权限时，路径、请求头、正文匹配条件、证书校验名及 UDP 报文会隐藏。"
    ));
    check["additionalProperties"] = json!(false);
    check["allOf"] = json!([
        {"if":{"properties":{"kind":{"enum":["tcp","tls","udp"]}}},
         "then":{"properties":{"path":{"type":"null"},"headers":{"maxProperties":0}}}},
        {"if":{"properties":{"kind":{"enum":["https","wss","tls"]}}},
         "else":{"properties":{"server_name":{"type":"null"}}}},
        {"if":{"properties":{"kind":{"enum":["http","https"]}}},
         "else":{"properties":{"expected_statuses":{"maxItems":0},"method":{"type":"null"},
            "body_contains":{"type":"null"},"body_not_contains":{"type":"null"}}}},
        {"if":{"anyOf":[
            {"required":["body_contains"],"properties":{"body_contains":{"type":"string"}}},
            {"required":["body_not_contains"],"properties":{"body_not_contains":{"type":"string"}}}
         ]},"then":{"properties":{
            "method":{"enum":["GET",null]},
            "headers":{"propertyNames":{"not":{"pattern":"^[Aa][Cc][Cc][Ee][Pp][Tt]-[Ee][Nn][Cc][Oo][Dd][Ii][Nn][Gg]$"}}}
         }}},
        {"if":{"properties":{"kind":{"const":"udp"}}},
         "else":{"properties":{"udp_payload_hex":{"const":""},"udp_expect_hex":{"const":""}}}}
    ]);
    schemas["RouteHealthCheck"] = check;
    schemas["RouteTargetHealthPolicy"] = json!({
        "if":{"required":["health_check"],"properties":{"health_check":{"type":"object"}}},
        "then":{
            "if":{"properties":{"health_check":{"properties":{"kind":{"const":"udp"}}}}},
            "then":{"properties":{"targets":{"items":{"properties":{"protocol":{"const":"udp"}}}}}},
            "else":{"properties":{"targets":{"items":{"properties":{"protocol":{"const":"tcp"}}}}}}
        }
    });
    schemas["RouteHealth"] = object(
        &[
            "status",
            "checked_at_ms",
            "consecutive_failures",
            "consecutive_successes",
            "latency_ms",
            "reason",
            "http_status",
        ],
        json!({
            "status":{"enum":["disabled","paused","waiting_for_listener","pending","healthy","degraded","unhealthy"]},
            "checked_at_ms":nullable("integer"),"consecutive_failures":{"type":"integer","minimum":0},
            "consecutive_successes":{"type":"integer","minimum":0,"maximum":65535,
                "description":"最近连续成功次数，恢复期间与 recovery_threshold 比较。"},
            "latency_ms":{"type":["integer","null"],"minimum":0,"description":"最近一次检查的耗时，单位毫秒。"},
            "reason":{"enum":[null,"timeout","backend_connection_failed","invalid_http_response",
                "unexpected_http_status","tls_handshake_failed","udp_response_mismatch","invalid_websocket_upgrade",
                "recovering","response_too_slow","body_mismatch","body_forbidden","body_too_large",
                "invalid_http_body","unsupported_content_encoding"]},
            "http_status":nullable("integer")
        }),
    );
}

fn body_match(rule: &str) -> Value {
    let description = format!(
        "{rule}仅允许 HTTP/HTTPS 的 GET，长度 1–256 个 UTF-8 字节，不能全为空白。\
         启用后固定请求 identity 编码，禁止自定义 Accept-Encoding。最多读取前 64 KiB，超出仍无法判定时失败。"
    );
    json!({"type":["string","null"],"minLength":1,"maxLength":256,"pattern":"\\S","description":description})
}

fn datagram(description: &str) -> Value {
    json!({"type":"string","maxLength":2048,"pattern":"^([0-9a-fA-F]{2})*$","description":description})
}

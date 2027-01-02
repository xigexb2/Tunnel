use super::{Value, json, reference};

/// Web 回源运行参数按字段覆盖，省略的字段使用网关默认行为。
pub(super) fn register(schemas: &mut Value) {
    let timeout = json!({"type":["integer","null"],"minimum":100,"maximum":86_400_000});
    let names = json!({
        "type":"array","maxItems":24,"uniqueItems":true,
        "items":{"type":"string","minLength":1,"maxLength":64},
        "description":"HTTP 头名称，忽略大小写。不得重复或指定 Host、连接控制、来源及网关保留头。"
    });
    schemas["WebProxyRedirect"] = json!({
        "type":"object","additionalProperties":false,"required":["from","to"],
        "description":"按区分大小写的字面前缀替换响应 Location。两项均禁止换行和其他控制字符。",
        "properties":{
            "from":{"type":"string","minLength":1,"pattern":r"\S","examples":["https://internal.example.com/"]},
            "to":{"type":"string","examples":["https://app.example.com/"]}
        }
    });
    schemas["WebProxyOptions"] = json!({
        "type":"object","additionalProperties":false,
        "description":"仅适用于 Web 反向代理。连接、读取、发送超时单位为毫秒，省略时沿用网关默认值。",
        "properties":{
            "connect_timeout_ms":timeout,"read_timeout_ms":timeout,"send_timeout_ms":timeout,
            "client_max_body_size":{"type":["integer","null"],"minimum":0,"maximum":u64::MAX,
                "description":"请求体大小上限，单位为字节，0 表示不限。"},
            "hide_headers":names,"clear_request_headers":names,
            "host_mode":{"enum":["original","domain","proxy",null],
                "description":"original 保留来访 Host，domain 使用不含端口的来访域名，proxy 使用目标主机与非默认端口。显式 Host 改写优先。"},
            "ssl_name":{"type":["string","null"],"format":"hostname","maxLength":253,
                "description":"指定回源 TLS 的证书校验名与 SNI，必须为 DNS 名称。"},
            "redirect":{"anyOf":[reference("WebProxyRedirect"),{"type":"null"}]}
        }
    });
}

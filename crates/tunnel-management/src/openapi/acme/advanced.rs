//! 全局签发机构和域名覆盖使用同一套参数，敏感材料只出现在写入契约中。

use super::{Access, error, object, reference};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let schemas = &mut document["components"]["schemas"];
    schemas["AcmeAuthority"] = authority();
    schemas["AcmeOptions"] = options();
    schemas["AcmeEab"] = json!({
        "type":"object","additionalProperties":false,"writeOnly":true,
        "required":["kid","hmac"],
        "properties":{
            "kid":{"type":"string","minLength":1,"maxLength":256,"pattern":"^[!-~]+$","writeOnly":true},
            "hmac":{"type":"string","minLength":1,"maxLength":1024,"format":"password",
                "pattern":"^[A-Za-z0-9_-]+$","writeOnly":true,"description":"机构提供的无填充 Base64URL HMAC 密钥"}
        }
    });
    let revision = json!({"type":["integer","null"],"format":"int64","minimum":1,
        "description":"首次保存必须显式传 null，后续使用读取到的版本号"});
    let mut global = object(
        &["revision", "authority", "eab_configured"],
        json!({
            "revision":revision,"authority":reference("AcmeAuthority"),
            "eab_configured":{"type":"boolean","readOnly":true,"description":"已配置全局 EAB 凭据"}
        }),
    );
    global["additionalProperties"] = json!(false);
    schemas["AcmeSettings"] = global;
    let read = Access::AdminRead.operation(
        "getAcmeSettings",
        "读取全局默认 ACME 签发机构",
        &[],
        None,
        reference("AcmeSettings"),
    );
    let mut save = Access::AdminWrite.operation(
        "saveAcmeSettings",
        "按版本保存全局默认 ACME 签发机构",
        &[],
        Some(
            json!({"type":"object","additionalProperties":false,"required":["revision","authority"],
            "properties":{"revision":revision,"authority":reference("AcmeAuthority"),"eab":eab()}}),
        ),
        reference("AcmeSettings"),
    );
    save["description"] = json!(
        "未单独指定机构的域名在签发时使用全局设置。切换机构或目录时须重新提供所需的 EAB 凭据。"
    );
    save["responses"]["409"] = error("全局签发机构设置已变化，请刷新后重试");
    save["responses"]["413"] = error("全局签发机构配置超过 16 KiB");
    save["responses"]["503"] = error("服务端凭据保护密钥不可用");
    document["paths"]["/acme-settings"] = json!({"get":read,"put":save});
}

fn authority() -> Value {
    json!({
        "type":"object","additionalProperties":false,
        "description":concat!(
            "默认使用 Let's Encrypt。其生产与测试目录均不接受 EAB。ZeroSSL 可在实际签发时通过联系邮箱申请 EAB。",
            "自定义机构按需设置 EAB，其余机构须提供 EAB。"
        ),
        "properties":{
            "issuer":{"type":"string","default":"letsencrypt","enum":[
                "letsencrypt","letsencrypt_staging","actalis","digicert","globalsign","google",
                "sectigo","sslcom","zerossl","litessl","custom"
            ]},
            "directory_url":{"type":["string","null"],"maxLength":2048,"format":"uri",
                "pattern":"^https://[^@?#\\s/]+(?:/[^?#\\s]*)?$",
                "description":concat!(
                    "自定义机构须填写完整 HTTPS 目录。禁止用户信息、查询和片段。",
                    "DigiCert、GlobalSign、Sectigo、SSL.com 可指定对应机构域名的租户目录，其余预置机构使用默认目录。"
                )},
            "order_timeout_seconds":{"type":"integer","minimum":30,"maximum":420,"default":420},
            "proxy_id":{"type":["string","null"],"format":"uuid",
                "description":"可选的系统代理标识，省略或填 null 时直接连接 ACME 机构"}
        },
        "if":{"required":["issuer"],"properties":{"issuer":{"const":"custom"}}},
        "then":{"required":["directory_url"],"properties":{"directory_url":{"type":"string"}}}
    })
}

fn options() -> Value {
    json!({
        "type":"object","additionalProperties":false,
        "properties":{
            "key_source":{"type":"string","enum":["random","reuse","custom"],"default":"random",
                "description":"每次生成、复用当前证书私钥或使用自定义私钥。复用和自定义均需匹配算法。"},
            "key_algorithm":{"type":"string","default":"EC384","enum":["EC256","EC384","RSA2048","RSA3072","RSA4096","RSA8192"]},
            "additional_domains":{"type":"array","maxItems":99,"uniqueItems":true,"default":[],
                "items":{"type":"string","minLength":1,"maxLength":253},
                "description":"附加域名不重复列出主域名，连同主域名最多 100 个。通配域名须使用 DNS-01。"},
            "authority":{"anyOf":[reference("AcmeAuthority"),{"type":"null"}],"description":"为空时继承全局机构和全局 EAB"},
            "validity_hours":{"type":["integer","null"],"minimum":1,"maximum":8760,"description":"申请的有效期，实际期限由机构决定"},
            "preferred_chain":{"type":["string","null"],"minLength":1,"maxLength":128,"pattern":"^[!-~](?:[ -~]*[!-~])?$"},
            "profile":{"type":["string","null"],"minLength":1,"maxLength":64,"pattern":"^[A-Za-z0-9_.-]+$"},
            "omit_common_name":{"type":"boolean","default":true,"description":"省略证书通用名。若显式填写通用名，主域名最多 64 字节。"},
            "dns_resolvers":{"type":"array","maxItems":10,"default":[],
                "items":{"type":"string","maxLength":2048,"pattern":resolver_pattern()},
                "description":"DNS-01 专用，最多 10 个解析器，支持 IPv4、UDP、TCP、DoT、DoH 和 DoQ"},
            "dns_wait_seconds":{"type":["integer","null"],"minimum":1,"maximum":300},
            "dns_timeout_seconds":{"type":["integer","null"],"minimum":1,"maximum":300},
            "dns_ttl_seconds":{"type":["integer","null"],"minimum":1,"maximum":86400,
                "description":"Cloudflare 最少 120 秒，GoDaddy 最少 600 秒，Porkbun、Linode、Gandi 最少 300 秒，其余最少 1 秒"},
            "disable_cname":{"type":"boolean","default":false},
            "max_retries":{"type":"integer","minimum":0,"maximum":10,"default":5,"description":"首次签发或续签失败后的自动重试次数。设为 0 时仅手动重试。"},
            "disable_ari":{"type":"boolean","default":true,"description":"关闭 ACME 续期建议。允许 ARI 时，机构建议只能提前本地续期时间。"}
        }
    })
}

fn resolver_pattern() -> &'static str {
    concat!(
        r"^(?:(?:udp|tcp|tls|dot|quic|doq)://[^\s/?#]+(?::[0-9]{1,5})?|",
        r"(?:https|doh)://[^\s?#]+|",
        r"(?:[1-9][0-9]?|1[0-9]{2}|2[01][0-9]|22[0-3])",
        r"(?:\.(?:0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])){3}",
        r"(?::(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?)$"
    )
}

fn eab() -> Value {
    json!({
        "anyOf":[reference("AcmeEab"),{"type":"null"}],"writeOnly":true,
        "description":"省略时仅在机构与目录未变时保留。传 null 清除，强制 EAB 的机构不允许清除。域名仅在覆盖机构时设置。"
    })
}

pub(super) fn policy_input(revision: Value, days: Value) -> Value {
    let mut schema = object(
        &["provider", "email", "enabled", "revision"],
        json!({
            "provider":reference("DomainRenewalProvider"),
            "email":{"type":"string","format":"email","maxLength":254},
            "enabled":{"type":"boolean"},"revision":revision,"renew_before_days":days,
            "credential_id":{"anyOf":[reference("AcmeDnsCredentialId"),{"type":"null"}]},
            "options":{"anyOf":[reference("AcmeOptions"),{"type":"null"}]},"eab":eab(),
            "custom_private_key_pem":{"type":["string","null"],"maxLength":16384,"writeOnly":true,"format":"password",
                "description":"仅自定义来源可提供最多 16 KiB 的未加密 PEM 私钥。继续使用自定义来源时，省略或传 null 沿用原私钥。"}
        }),
    );
    schema["additionalProperties"] = json!(false);
    schema["if"] = json!({"properties":{"provider":{"const":"http01"}}});
    schema["then"] = json!({"properties":{"credential_id":{"type":"null"}}});
    schema["else"] =
        json!({"required":["credential_id"],"properties":{"credential_id":{"type":"string"}}});
    let mut constraints = vec![condition(
        &["http01"],
        json!({
            "additional_domains":{"items":{"not":{"pattern":"[*]"}}},
            "dns_resolvers":{"maxItems":0},"dns_wait_seconds":{"type":"null"},
            "dns_timeout_seconds":{"type":"null"},"dns_ttl_seconds":{"type":"null"},"disable_cname":{"const":false}
        }),
    )];
    for (providers, minimum) in [
        (&["cloudflare"][..], 120),
        (&["godaddyv3"][..], 600),
        (&["porkbun", "linode", "gandiv5"][..], 300),
    ] {
        constraints.push(condition(
            providers,
            json!({"dns_ttl_seconds":{"minimum":minimum}}),
        ));
    }
    schema["allOf"] = Value::Array(constraints);
    schema
}

fn condition(providers: &[&str], options: Value) -> Value {
    json!({
        "if":{"properties":{"provider":{"enum":providers}}},
        "then":{"properties":{"options":{"properties":options}}}
    })
}

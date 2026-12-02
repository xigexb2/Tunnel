//! 描述公网证书 DNS-01 自动续签策略的接口契约。

use super::{Access, error, nullable, object, parameter, reference};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let host = parameter(
        "host",
        "path",
        true,
        json!({"type":"string","maxLength":253}),
    );
    let revision = json!({"type":"integer","format":"int64","minimum":1});
    let input_revision =
        json!({"type":"integer","format":"int64","minimum":0,"description":"首次配置使用 0"});
    let revision_query = parameter("revision", "query", true, revision.clone());
    let mut save = Access::AdminWrite.operation(
        "saveDomainRenewal",
        "按版本保存域名 DNS-01 签发与续签策略",
        std::slice::from_ref(&host),
        Some(object(
            &["provider", "email", "enabled", "revision"],
            json!({
                "provider": reference("DomainRenewalProvider"),
                "email": {"type":"string","format":"email","maxLength":254},
                "enabled": {"type":"boolean"}, "revision":input_revision,
                "credentials":reference("DomainRenewalCredentials")
            }),
        )),
        reference("DomainRenewalResponse"),
    );
    save["responses"]["503"] = error("服务端未启用 DNS-01 签发组件");
    let mut schedule = Access::AdminWrite.operation(
        "runDomainRenewal",
        "为已启用策略调度一次 DNS-01 签发",
        std::slice::from_ref(&host),
        Some(object(&["revision"], json!({"revision":revision}))),
        reference("DomainRenewalResponse"),
    );
    schedule["responses"]["429"] = error("签发正在执行或最近已试过，请稍后重试");
    schedule["responses"]["503"] = error("服务端未启用 DNS-01 签发组件");
    let paths = &mut document["paths"];
    paths["/public-domains/{host}/renewal"] = json!({
        "get":Access::Read.operation("getDomainRenewal","读取域名续签状态",std::slice::from_ref(&host),None,reference("DomainRenewalResponse")),
        "put":save,
        "delete":Access::AdminWrite.operation("deleteDomainRenewal","删除续签策略及其 DNS 凭据",&[host,revision_query],None,object(
            &["deleted"],json!({"deleted":{"type":"boolean"}})
        ))
    });
    paths["/public-domains/{host}/renewal/run"] = json!({"post":schedule});

    let schemas = &mut document["components"]["schemas"];
    schemas["DomainRenewalProvider"] =
        json!({"type":"string","enum":["cloudflare","alidns","tencentcloud","route53"]});
    let secret =
        json!({"type":"string","minLength":1,"maxLength":256,"format":"password","writeOnly":true});
    schemas["DomainRenewalCredentials"] = object(
        &[],
        json!({
            "api_token":secret, "access_key_id":secret, "access_key_secret":secret, "secret_id":secret, "secret_key":secret
        }),
    );
    schemas["DomainRenewalCredentials"]["writeOnly"] = json!(true);
    schemas["DomainRenewalCredentials"]["description"] =
        json!("首次保存或更换服务商时需要提供完整凭据。服务商不变时可省略此对象以保留原凭据。");
    schemas["DomainRenewalPolicy"] = object(
        &[
            "provider",
            "email",
            "enabled",
            "revision",
            "status",
            "next_attempt_at",
            "last_attempt_at",
            "last_success_at",
            "last_error",
        ],
        json!({
            "provider":reference("DomainRenewalProvider"), "email":{"type":"string","format":"email"},
            "enabled":{"type":"boolean"}, "revision":revision,
            "status":{"type":"string","enum":["idle","scheduled","running","succeeded","failed"]},
            "next_attempt_at":nullable("integer"), "last_attempt_at":nullable("integer"),
            "last_success_at":nullable("integer"),
            "last_error":{"enum":["credential","provider","timeout","certificate","unavailable",null]}
        }),
    );
    schemas["DomainRenewalResponse"] = object(
        &["available", "policy"],
        json!({
            "available":{"type":"boolean"}, "policy":{"anyOf":[reference("DomainRenewalPolicy"),{"type":"null"}]}
        }),
    );
}

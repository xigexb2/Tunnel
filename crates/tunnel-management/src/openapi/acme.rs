//! 描述公网证书 ACME 签发和自动续签的接口契约。

use super::{Access, error, nullable, object, parameter, reference};
use serde_json::{Value, json};

mod advanced;
mod logs;

pub(super) fn register(document: &mut Value) {
    advanced::register(document);
    let host = parameter(
        "host",
        "path",
        true,
        json!({"type":"string","maxLength":253}),
    );
    logs::register(document, &host);
    let revision = json!({"type":"integer","format":"int64","minimum":1});
    let days = json!({
        "type":"integer","minimum":2,"maximum":60,"default":10,
        "description":"到期前的续签天数。若证书安装后的有效期短于或等于该窗口，则在约三分之二有效期后续签。"
    });
    let input_revision =
        json!({"type":"integer","format":"int64","minimum":0,"description":"首次配置使用 0"});
    let revision_query = parameter("revision", "query", true, revision.clone());
    let mut save = Access::AdminWrite.operation(
        "saveDomainRenewal",
        "按版本保存域名 HTTP-01 或 DNS-01 签发与续签策略",
        std::slice::from_ref(&host),
        Some(advanced::policy_input(input_revision, days.clone())),
        reference("DomainRenewalResponse"),
    );
    save["description"] = json!(
        "DNS-01 必须引用所属账号已有的 DNS 凭据，续签时读取最新密钥。HTTP-01 不使用 DNS 凭据且不支持通配域名。启用策略后，没有证书或已到期时自动安排签发。保存策略不会重置五分钟签发冷却时间。更新时省略 options 保留原设置，首次省略使用默认值。"
    );
    save["responses"]["413"] = error("域名续签配置超过 64 KiB");
    save["responses"]["503"] = error("服务端未启用 ACME 签发组件");
    let mut schedule = Access::AdminWrite.operation(
        "runDomainRenewal",
        "按已启用的策略调度一次 ACME 签发或重签",
        std::slice::from_ref(&host),
        Some(object(&["revision"], json!({"revision":revision}))),
        reference("DomainRenewalResponse"),
    );
    schedule["responses"]["429"] = error("签发正在执行或最近已试过，请稍后重试");
    schedule["description"] = json!(
        "提交异步任务，使用当前策略的验证方式与凭据。五分钟内不重复签发。读取续签状态可查询结果和下次计划时间。"
    );
    schedule["responses"]["503"] = error("服务端未启用 ACME 签发组件");
    let paths = &mut document["paths"];
    paths["/public-domains/{host}/renewal/credentials"] = json!({
        "get":Access::AdminRead.operation("listDomainRenewalCredentials","列出域名所属账号可用于 DNS-01 的凭据",
            std::slice::from_ref(&host),None,reference("AcmeDnsCredentialChoices"))
    });
    paths["/public-certificates/{id}/issuance/credentials"] = json!({
        "get":Access::AdminRead.operation("listPublicCertificateIssuanceCredentials","列出SSL证书所属账号可用于 DNS-01 的凭据",
            &[parameter("id","path",true,json!({"type":"string"}))],None,reference("AcmeDnsCredentialChoices"))
    });
    paths["/public-domains/{host}/renewal"] = json!({
        "get":Access::Read.operation("getDomainRenewal","读取域名续签状态",std::slice::from_ref(&host),None,reference("DomainRenewalResponse")),
        "put":save,
        "delete":Access::AdminWrite.operation("deleteDomainRenewal","删除续签策略、独立 EAB 凭据和私钥，保留共享 DNS 凭据",&[host,revision_query],None,object(
            &["deleted"],json!({"deleted":{"type":"boolean"}})
        ))
    });
    paths["/public-domains/{host}/renewal/run"] = json!({"post":schedule});

    let schemas = &mut document["components"]["schemas"];
    schemas["DomainRenewalProvider"] = json!({
        "type":"string","enum":[
            "http01","cloudflare","alidns","tencentcloud","route53","huaweicloud","baiducloud",
            "dnsla","gname","digitalocean","godaddyv3","porkbun","linode","vultr",
            "vercel","netlify","gandiv5"
        ],
        "description":"http01 使用 HTTP-01 验证，需要公网 80 端口可访问。其余服务商使用 DNS-01，支持通配域名。"
    });
    schemas["AcmeDnsCredentialId"] = json!({
        "type":"string","minLength":1,"maxLength":96,
        "description":"资源所属账号的 DNS 凭据编号，支持中文及其他 Unicode 字符，最多 96 个字符且最多 384 个 UTF-8 字节。控制字符、空白、路径分隔符和命令边界字符会被拒绝。仅在资源菜单维护认证信息。"
    });
    schemas["AcmeDnsProvider"] = json!({
        "allOf":[reference("DomainRenewalProvider"),{"not":{"const":"http01"}}]
    });
    schemas["AcmeDnsCredentialChoices"] = object(
        &["items"],
        json!({"items":{"type":"array","items":object(
            &["credential_id","provider"],
            json!({"credential_id":reference("AcmeDnsCredentialId"),"provider":reference("AcmeDnsProvider")}),
        )}}),
    );
    schemas["DomainRenewalPolicy"] = object(
        &[
            "provider",
            "credential_id",
            "email",
            "enabled",
            "renew_before_days",
            "revision",
            "status",
            "next_attempt_at",
            "last_attempt_at",
            "last_success_at",
            "last_error",
            "failure_count",
            "options",
            "eab_configured",
            "custom_key_configured",
        ],
        json!({
            "credential_id":{"anyOf":[reference("AcmeDnsCredentialId"),{"type":"null"}]},
            "provider":reference("DomainRenewalProvider"), "email":{"type":"string","format":"email"},
            "enabled":{"type":"boolean"}, "revision":revision, "renew_before_days":days,
            "options":reference("AcmeOptions"),
            "eab_configured":{"type":"boolean","readOnly":true,"description":"是否已保存该域名的独立 EAB 凭据"},
            "custom_key_configured":{"type":"boolean","readOnly":true,"description":"是否已保存该域名的自定义私钥"},
            "status":{"type":"string","enum":["idle","scheduled","running","succeeded","failed","exhausted"]},
            "failure_count":{"type":"integer","minimum":0,"description":"本轮连续失败次数，含首次申请。自动重试用完后仍可手动重试。"},
            "next_attempt_at":nullable("integer"), "last_attempt_at":nullable("integer"),
            "last_success_at":nullable("integer"),
            "last_error":{"enum":["credential","provider","timeout","certificate","unavailable",null]}
        }),
    );
    schemas["DomainRenewalPolicy"]["additionalProperties"] = json!(false);
    schemas["DomainRenewalResponse"] = object(
        &["available", "policy"],
        json!({
            "available":{"type":"boolean"}, "policy":{"anyOf":[reference("DomainRenewalPolicy"),{"type":"null"}]}
        }),
    );
}

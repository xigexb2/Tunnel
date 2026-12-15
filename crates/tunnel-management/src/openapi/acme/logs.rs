//! 签发诊断仅提供结构化状态码，不暴露签发命令、挑战内容和原始日志。

use super::{Access, object, reference};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value, host: &Value) {
    let mut read = Access::Read.operation(
        "listDomainRenewalLogs",
        "读取域名最近 50 次签发诊断",
        std::slice::from_ref(host),
        None,
        object(
            &["items"],
            json!({"items":{"type":"array","maxItems":50,"items":reference("DomainAcmeLog")}}),
        ),
    );
    read["description"] = json!(
        "按开始时间倒序。域名所属账号和管理员可读取。签发与清理独立记录，签发成功也可能有清理警告。超过十分钟仍未完成的任务显示为中断。"
    );
    document["paths"]["/public-domains/{host}/renewal/logs"] = json!({"get":read});
    let stamp = json!({"type":["integer","null"],"format":"int64","description":"Unix 秒"});
    let mut row = object(
        &[
            "started_at",
            "finished_at",
            "provider",
            "issuer",
            "domain_count",
            "key_algorithm",
            "status",
            "stage",
            "cleanup",
            "reason",
            "next_attempt_at",
        ],
        json!({
            "started_at":{"type":"integer","format":"int64","description":"开始时间，Unix 秒"},
            "finished_at":stamp,"next_attempt_at":stamp,
            "provider":reference("DomainRenewalProvider"),
            "issuer":{"type":"string","description":"本次任务使用的签发机构"},
            "domain_count":{"type":"integer","minimum":1,"maximum":100},
            "key_algorithm":{"type":"string","enum":["EC256","EC384","RSA2048","RSA3072","RSA4096","RSA8192"]},
            "status":{"type":"string","enum":["running","issued","failed","superseded","interrupted"]},
            "stage":{"type":"string","enum":["prepare","order","challenge","propagation","validation","download","publish","complete"]},
            "cleanup":{"type":"string","enum":["not_needed","pending","completed","failed","unconfirmed"]},
            "reason":{"enum":["credential","provider","timeout","certificate","unavailable",
                "dns_present","dns_propagation","dns_cleanup","http_challenge",
                "acme_unauthorized","acme_rate_limited","acme_caa","acme_eab","acme_rejected","acme_connection",null]}
        }),
    );
    row["additionalProperties"] = json!(false);
    document["components"]["schemas"]["DomainAcmeLog"] = row;
}

//! DDNS 管理接口的 OpenAPI 描述。

use super::{Access, object, operation, reference, uuid_schema};
use serde_json::{Value, json};

/// 注册 DDNS 相关的共享数据结构。
pub(super) fn schemas(schemas: &mut Value) {
    schemas["DdnsMode"] = json!({
        "type":"string",
        "enum":["server_managed"]
    });
    schemas["DdnsAddressFamily"] = json!({
        "type":"string",
        "enum":["ipv4","ipv6"]
    });
    schemas["DdnsRecordType"] = json!({
        "type":"string",
        "enum":["A","AAAA","TXT","CNAME","MX","SRV","CAA","NS","PTR"]
    });
    let probe_urls = json!({
        "type":"array",
        "items":{"type":"string","format":"uri","pattern":"^https://"},
        "minItems":0,
        "maxItems":9
    });
    schemas["DdnsTaskInput"] = object(
        &[
            "client_id",
            "name",
            "provider",
            "zone",
            "record_name",
            "record_kind",
            "record_type",
        ],
        json!({
            "client_id":uuid_schema(),
            "name":{"type":"string","minLength":1,"maxLength":120},
            "remark":{"type":"string","maxLength":500},
            "mode":reference("DdnsMode"),
            "provider":{"type":"string"},
            "credential_id":{"type":"string","maxLength":96,
                "description":"凭据编号支持中文及其他 Unicode 字符，最多 96 个字符且最多 384 个 UTF-8 字节。不能包含空白、控制字符、路径分隔符或命令边界字符。"},
            "zone":{"type":"string"},
            "record_name":{"type":"string"},
            "record_kind":reference("DdnsRecordType"),
            "record_type":reference("DdnsAddressFamily"),
            "enabled":{"type":"boolean"},
            "interval_secs":{"type":"integer"},
            "min_change_interval_secs":{"type":"integer"},
            "confirm_samples":{"type":"integer"},
            "probe_urls":probe_urls,
            "ttl":{"type":"integer"}
        }),
    );
    schemas["DdnsTask"] = object(
        &[
            "id",
            "owner",
            "client_id",
            "name",
            "remark",
            "mode",
            "provider",
            "credential_id",
            "zone",
            "record_name",
            "record_kind",
            "record_type",
            "enabled",
            "interval_secs",
            "min_change_interval_secs",
            "confirm_samples",
            "revision",
            "probe_urls",
            "ttl",
        ],
        json!({
            "id":uuid_schema(),
            "owner":{"type":"string"},
            "client_id":uuid_schema(),
            "name":{"type":"string","minLength":1,"maxLength":120},
            "remark":{"type":"string","maxLength":500},
            "mode":reference("DdnsMode"),
            "provider":{"type":"string"},
            "credential_id":{"type":["string","null"],"maxLength":96,
                "description":"凭据编号支持中文及其他 Unicode 字符，最多 96 个字符且最多 384 个 UTF-8 字节。不能包含空白、控制字符、路径分隔符或命令边界字符。"},
            "zone":{"type":"string"},
            "record_name":{"type":"string"},
            "record_kind":reference("DdnsRecordType"),
            "record_type":reference("DdnsAddressFamily"),
            "enabled":{"type":"boolean"},
            "interval_secs":{"type":"integer"},
            "min_change_interval_secs":{"type":"integer"},
            "confirm_samples":{"type":"integer"},
            "revision":reference("Decimal"),
            "probe_urls":probe_urls,
            "ttl":{"type":"integer"}
        }),
    );
    schemas["DdnsObservation"] = object(
        &[
            "task_id",
            "client_id",
            "probe_id",
            "observed",
            "observed_at",
            "sequence",
            "config_revision",
        ],
        json!({
            "task_id":uuid_schema(),
            "client_id":uuid_schema(),
            "probe_id":{"type":"string"},
            "observed":{"type":"object"},
            "observed_at":{"type":"integer"},
            "sequence":{"type":"integer"},
            "config_revision":{"type":"integer"}
        }),
    );
    schemas["DdnsCredentialInput"] = object(
        &["credential_id", "provider", "credentials"],
        json!({
            "credential_id":{"type":"string","minLength":1,"maxLength":96,
                "description":"支持中文及其他 Unicode 字符，最多 96 个字符且最多 384 个 UTF-8 字节。不能包含空白、控制字符、路径分隔符或命令边界字符。"},
            "provider":{"type":"string","enum":["cloudflare","ali_dns","dnspod","route53","digitalocean","linode","vultr","godaddyv3","huaweicloud","baiducloud","porkbun","vercel","netlify","gandiv5","custom_webhook","tencentcloud","dnsla","gname"]},
            "credentials":{"type":"object","writeOnly":true,"minProperties":1,"additionalProperties":{"type":"string"}},
            "revision":reference("Decimal")
        }),
    );
    schemas["DdnsCredential"] = object(
        &["credential_id", "provider", "revision", "updated_at"],
        json!({
            "credential_id":{"type":"string"},
            "provider":{"type":"string"},
            "revision":reference("Decimal"),
            "updated_at":{"type":"integer"}
        }),
    );
    schemas["DdnsManualRecordInput"] = object(
        &[],
        json!({
            "address":{"type":"string","maxLength":64},
            "value":{
                "type":"object",
                "required":["kind","record_type","value"],
                "properties":{
                    "kind":{"const":"text"},
                    "record_type":reference("DdnsRecordType"),
                    "value":{"type":"string","maxLength":4096}
                }
            }
        }),
    );
}

pub(super) fn register(document: &mut Value) {
    let paths = document["paths"].as_object_mut().expect("OpenAPI paths");
    let task = reference("DdnsTask");
    paths.insert("/ddns".into(), serde_json::json!({
        "get": operation("listDdnsTasks", "列出 DDNS 任务", &[], None, serde_json::json!({"type":"array","items":task})),
        "post": Access::Write.operation("createDdnsTask", "创建 DDNS 任务", &[], Some(reference("DdnsTaskInput")), task)
    }));
    paths.insert("/ddns/{id}".into(), serde_json::json!({
        "delete": Access::Write.operation("deleteDdnsTask", "删除 DDNS 任务", &[], None, object(&["deleted"], serde_json::json!({"deleted":{"type":"boolean"}})))
    }));
    paths.insert("/ddns/{id}/record".into(), serde_json::json!({
        "put": Access::Write.operation("setDdnsRecord", "手动设置 DDNS 记录", &[], Some(reference("DdnsManualRecordInput")), serde_json::json!({"type":"object"}))
    }));
    paths.insert("/ddns/{id}/observations".into(), serde_json::json!({
        "post": Access::Write.operation("submitDdnsObservation", "提交客户端公网地址观测", &[], Some(reference("DdnsObservation")), serde_json::json!({"type":"object"}))
    }));
    paths.insert("/ddns/credentials".into(), serde_json::json!({
        "get": operation("listDdnsCredentials", "列出 DNS 凭据元数据", &[], None, serde_json::json!({"type":"array","items":reference("DdnsCredential")})),
        "post": Access::Write.operation("saveDdnsCredential", "保存 DNS 服务商凭据", &[], Some(reference("DdnsCredentialInput")), reference("DdnsCredential"))
    }));
    paths.insert("/ddns/credentials/{id}".into(), serde_json::json!({
        "delete": Access::Write.operation("deleteDdnsCredential", "删除未被引用的 DNS 服务商凭据", &[], None, object(&["deleted"], serde_json::json!({"deleted":{"type":"boolean"}})))
    }));
    paths.insert("/ddns/echo".into(), serde_json::json!({"get": operation("ddnsEcho", "返回当前请求的公网地址", &[], None, serde_json::json!({"type":"object"}))}));
}

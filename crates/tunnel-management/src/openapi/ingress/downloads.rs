//! 域名历史只公开元数据，证书链与私钥使用单独的受控下载操作。

use super::super::{Access, array, credentials::verification, error, object, parameter};
use serde_json::{Value, json};

pub(super) fn register(document: &mut Value) {
    let paths = &mut document["paths"];
    let mut history = Access::AdminRead.operation(
        "listPublicDomainCertificateHistory",
        "查看域名最近五份历史证书，不含当前证书",
        &[parameter(
            "host",
            "path",
            true,
            json!({"type":"string","description":"登记的域名或通配域名"}),
        )],
        None,
        array("PublicDomainCertificate"),
    );
    history["responses"]["200"]["content"]["application/json"]["schema"]["maxItems"] = json!(5);
    history["responses"]["404"] = error("域名不存在");
    let clear=Access::AdminWrite.operation("clearDetachedCertificateHistory",
        "按确认的指纹顺序清理已无当前证书的域名历史",&[parameter("host","path",true,json!({"type":"string"}))],
        Some(object(&["fingerprints"],json!({"fingerprints":{"type":"array","minItems":1,"maxItems":5,"items":{"type":"string"}}}))),
        object(&["deleted"],json!({"deleted":{"const":true}})));
    paths["/public-domains/{host}/certificate/history"] = json!({"get":history,"delete":clear});
    let selection = object(
        &["host", "fingerprint"],
        json!({
            "host":{"type":"string","description":"登记的域名或通配域名"},
            "fingerprint":{"type":"string","description":"所选证书链的指纹，续签后须重新确认"},
            "historical":{"type":"boolean","default":false,"description":"仅从历史中下载，允许过期证书，不影响业务入口"}
        }),
    );
    let chain = attachment(
        "downloadPublicDomainFullchain",
        "下载指定域名证书链",
        "fullchain.pem",
        selection.clone(),
    );
    let key = attachment(
        "downloadPublicDomainPrivateKey",
        "二次验证后下载指定域名证书私钥",
        "privkey.key",
        verification(selection, "password"),
    );
    paths["/public-domain-certificates/fullchain"] = json!({"post":chain});
    paths["/public-domain-certificates/private-key"] = json!({"post":key});
    let mut upload = Access::AdminWrite.operation(
        "uploadPublicCertificateMaterial",
        "上传手动类型的SSL证书，替换时须覆盖全部已绑定域名",
        &[parameter("id", "path", true, json!({"type":"string"}))],
        Some(object(
            &["certificate_pem", "private_key_pem", "revision"],
            json!({
                "certificate_pem":{"type":"string","maxLength":49152},
                "private_key_pem":{"type":"string","maxLength":16384,"writeOnly":true},
                "revision":{"type":"integer","format":"int64","minimum":1}
            }),
        )),
        object(
            &["id", "fingerprint", "expires_at"],
            json!({
                "id":{"type":"string"},"fingerprint":{"type":"string"},
                "expires_at":{"type":"integer","format":"int64"}
            }),
        ),
    );
    upload["responses"]["400"] = error("证书类型、材料或域名覆盖范围无效");
    upload["responses"]["409"] = error("证书版本或域名关联已变化");
    paths["/public-certificates/{id}/material"] = json!({"put":upload});
    let mut archive = Access::AdminWrite.operation(
        "downloadPublicCertificateArchive",
        "二次验证后按主域名下载SSL证书完整链、叶证书和私钥",
        &[parameter("id", "path", true, json!({"type":"string"}))],
        Some(verification(
            object(&["fingerprint"], json!({"fingerprint":{"type":"string"}})),
            "password",
        )),
        Value::Null,
    );
    archive["responses"]["200"] = json!({
        "description":"主域名.tar.gz，含 -full.pem、-single.pem 和 .key 三个文件",
        "headers":{
            "Content-Disposition":{"schema":{"type":"string"}},
            "Cache-Control":{"schema":{"type":"string","const":"no-store"}}
        },
        "content":{"application/gzip":{"schema":{"type":"string","format":"binary"}}}
    });
    archive["responses"]["404"] = error("SSL证书不存在或未签发");
    archive["responses"]["409"] = error("证书已更新，请刷新后重新确认");
    paths["/public-certificates/{id}/download"] = json!({"post":archive});
}

fn attachment(id: &str, summary: &str, filename: &str, request: Value) -> Value {
    let mut op = Access::AdminWrite.operation(id, summary, &[], Some(request), Value::Null);
    op["responses"]["200"] = json!({
        "description":"指定代次的 PEM 文件，禁止缓存",
        "headers":{
            "Content-Disposition":{"schema":{"type":"string","const":format!("attachment; filename=\"{filename}\"")}},
            "Cache-Control":{"schema":{"type":"string","const":"no-store"}},
            "X-Content-Type-Options":{"schema":{"type":"string","const":"nosniff"}}
        },
        "content":{"application/octet-stream":{"schema":{"type":"string","format":"binary"}}}
    });
    op["responses"]["404"] = error("域名或当前证书不存在");
    op["responses"]["409"] = error("证书已更新或历史已移除，请刷新后重试");
    op
}

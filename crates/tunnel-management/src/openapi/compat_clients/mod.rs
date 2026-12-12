//! FRP 与中微子管理设置、证书生成及材料读取的操作契约。
//!
//! 创建时间：2026-12-11T22:33:00+08:00
//! 版本：0.0.1
//! 作者：xigexb

mod schemas;

use super::{Access, error, object, path_uuid, reference};
use serde_json::{Value, json};

/// 注册管理员可使用的兼容客户端设置和证书接口。
pub(super) fn register(document: &mut Value) {
    schemas::register(&mut document["components"]["schemas"]);
    let paths = &mut document["paths"];
    let read = Access::AdminRead;
    let write = Access::AdminWrite;
    for (protocol, id, label) in [("frp", "Frp", "FRP"), ("neutrino", "Neutrino", "中微子")] {
        let path = format!("/settings/compat-clients/{protocol}");
        let settings = reference(&format!("Compat{id}Settings"));
        let mut update = write.operation(
            &format!("updateCompat{id}Settings"),
            &format!("保存{label}设置"),
            &[],
            Some(reference(&format!("Compat{id}SettingsInput"))),
            settings.clone(),
        );
        update["description"] = json!(
            "仅系统管理员的登录会话可以访问。使用凭据挑战加密提交读取时返回的 revision 及设置。省略材料字段会保留当前值，传 null 会清除该字段。加密前的 JSON 最多为 512 KiB。证书链与 CA 证书的原始及规范化 PEM 均最多为 64 KiB。返回表示配置已保存，应用结果通过 runtime_revision、running 和 runtime_error 查询。"
        );
        update["responses"]["400"] = error("请求参数或设置无效，或控制端口已分配给业务入口");
        update["responses"]["409"] = error("配置版本已变化，请重新读取后提交");
        update["responses"]["429"] = error("配置更新任务已达到并发上限");
        update["responses"]["503"] = error("暂时无法读写兼容客户端配置");
        json_rejections(&mut update);
        paths[&path] = json!({
            "get": read.operation(
                &format!("getCompat{id}Settings"),
                &format!("查询{label}设置与材料配置状态"),
                &[],
                None,
                settings.clone(),
            ),
            "put": update,
        });
        paths[&path]["get"]["responses"]["503"] = error("暂时无法读取兼容客户端配置");

        let mut reveal = write.operation(
            &format!("revealCompat{id}Materials"),
            &format!("读取{label}凭据与公开证书"),
            &[],
            None,
            reference(&format!("Compat{id}Materials")),
        );
        reveal["responses"]["503"] = error("暂时无法读取兼容客户端配置");
        no_store(&mut reveal);
        paths[format!("{path}/reveal")]["post"] = reveal;

        let mut generate = write.operation(
            &format!("generateCompat{id}TlsCertificate"),
            &format!("生成并保存{label}自签 TLS 证书和私钥"),
            &[],
            Some(reference("CompatTlsCertificateInput")),
            settings,
        );
        generate["responses"]["400"] = error("请求参数或设置无效，或控制端口已分配给业务入口");
        generate["responses"]["409"] = error("配置版本已变化，请重新读取后提交");
        generate["responses"]["429"] = error("证书生成或配置更新任务已达到并发上限");
        generate["responses"]["503"] = error("暂时无法生成证书或写入兼容客户端配置");
        json_rejections(&mut generate);
        paths[format!("{path}/tls-certificate")]["post"] = generate;
    }
    paths["/settings/compat-clients/neutrino/truststore"]["post"] = truststore_operation();
    let id = [path_uuid("id")];
    let revision = json!({"type":"integer","format":"uint64","minimum":0});
    let input_rows =
        json!({"type":"array","maxItems":512,"items":reference("InstanceNeutrinoMappingInput")});
    let response = object(
        &["revision", "mappings", "legacy_count"],
        json!({
            "revision":revision, "mappings":{"type":"array","items":reference("CompatNeutrinoMapping")},
            "legacy_count": {"type":"integer","minimum":0}
        }),
    );
    paths["/clients/{id}/neutrino-mappings"] = json!({
        "get":Access::Read.operation("neutrinoInstanceMappings","读取当前中微子实例的端口映射",&id,None,response.clone()),
        "put":Access::Write.operation("saveNeutrinoInstanceMappings","按修订号更新当前实例的端口映射",&id,
            Some(object(&["revision","mappings"],json!({"revision":revision,"mappings":input_rows}))),response.clone())
    });
    paths["/clients/{id}/neutrino-legacy/remove"]["put"] = Access::Write.operation(
        "removeNeutrinoLegacyCredential",
        "撤销当前客户端的旧版中微子凭据",
        &id,
        Some(object(&["revision"], json!({"revision":revision}))),
        response,
    );
}

/// 描述使用客户端指定密码生成的中微子 JKS 下载。
fn truststore_operation() -> Value {
    let mut operation = Access::AdminWrite.operation(
        "downloadCompatNeutrinoTruststore",
        "下载密码保护的中微子 JKS 信任库",
        &[],
        Some(reference("CompatNeutrinoTruststoreInput")),
        json!({}),
    );
    operation["description"] = json!(
        "仅系统管理员的登录会话可以访问。使用凭据挑战加密提交 JKS 密码和可选的配置修订号。信任库包含 TLS 公开证书链，密码用于校验文件完整性。"
    );
    operation["responses"]["400"] = error("证书、JKS 密码或加密请求无效");
    operation["responses"]["404"] = error("尚未配置中微子 TLS 证书");
    operation["responses"]["409"] = error("配置版本已变化，请重新读取后下载");
    operation["responses"]["503"] = error("暂时无法读取兼容客户端配置或生成信任库");
    json_rejections(&mut operation);
    operation["responses"]["200"]["content"] = json!({
        "application/octet-stream":{"schema":{"type":"string","format":"binary"}}
    });
    operation["responses"]["200"]["headers"]["Content-Disposition"] = json!({
        "schema":{"type":"string","const":"attachment; filename=\"neutrino-trust.jks\""}
    });
    no_store(&mut operation);
    operation
}

/// 记录服务端读取 JSON 请求体时返回的错误状态。
fn json_rejections(operation: &mut Value) {
    operation["responses"]["413"] = error("请求体超过接口大小限制");
    operation["responses"]["415"] = error("请求的 Content-Type 须为 JSON");
    operation["responses"]["422"] = error("JSON 字段类型或结构不符合要求");
}

/// 记录涉及凭据读取或下载的响应缓存策略。
fn no_store(operation: &mut Value) {
    operation["responses"]["200"]["headers"]["Cache-Control"] =
        json!({"schema":{"type":"string","const":"no-store"}});
}

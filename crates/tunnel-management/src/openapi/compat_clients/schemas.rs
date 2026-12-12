//! 定义 FRP 与中微子设置、材料提交与证书请求的 OpenAPI 模式。
//!
//! 创建时间：2026-12-11T22:35:00+08:00
//! 版本：0.0.1
//! 作者：xigexb

use crate::openapi::{nullable, object, reference};
use serde_json::{Value, json};

/// 登记兼容客户端管理 API 使用的各项请求和响应模式。
pub(super) fn register(schemas: &mut Value) {
    frp(schemas);
    neutrino(schemas);
    schemas["CompatTlsCertificateInput"] = object(
        &["revision", "subject_alt_names"],
        json!({
            "revision":revision(),
            "subject_alt_names":{
                "type":"array","minItems":1,"maxItems":32,
                "items":{"type":"string","minLength":1,"maxLength":253},
                "description":"证书使用的 DNS 名称、IPv4 或 IPv6 地址。DNS 名称可以使用 *.example.com 形式。"
            }
        }),
    );
    schemas["CompatTlsCertificateInput"]["additionalProperties"] = json!(false);
    schemas["CompatNeutrinoTruststoreInput"] = object(
        &["password"],
        json!({
            "password":{
                "type":"string","format":"password","minLength":1,"maxLength":1024,"writeOnly":true,
                "description":"客户端指定的 JKS 密码，长度按 UTF-16 计算为 1 至 1024 个码元。"
            },
            "revision":{
                "type":["integer","null"],"format":"uint64","minimum":0,
                "description":"最近一次读取的中微子配置修订号。省略或为空时导出最新配置的证书。"
            }
        }),
    );
    schemas["CompatNeutrinoTruststoreInput"]["additionalProperties"] = json!(false);
}

/// 定义 FRP 公开设置和显式读取、加密提交所使用的材料模式。
fn frp(schemas: &mut Value) {
    let fields = json!({
        "revision":revision(),
        "enabled":{"type":"boolean"},
        "legacy_tcp_listener":{"type":"boolean","description":"同时保留上一个版本的独立 TCP 控制入口。"},
        "control":{"type":"string","description":"旧版 FRP 独立控制入口的 IP 地址与端口。"},
        "kcp":nullable("string"),
        "quic":nullable("string"),
        "http":nullable("string"),
        "https":nullable("string"),
        "tcpmux":nullable("string"),
        "wire_protocol":{"type":"string","enum":["auto","v1","v2"]},
        "subdomain_host":{"type":["string","null"],"minLength":1,"maxLength":253},
        "allow_port_groups":{
            "type":"array","maxItems":512,
            "items":{"type":"string","minLength":1,"maxLength":256}
        },
        "allow_ports":{
            "type":"array","maxItems":512,"items":{"type":"string","maxLength":32},
            "description":"单端口或闭区间，例如 7000 或 7001-7010。"
        },
        "auth_oidc_subject":{"type":["string","null"],"minLength":1,"maxLength":1024},
        "auth_heartbeats":{"type":"boolean"},
        "auth_new_work_conns":{"type":"boolean"},
        "tcp_mux":{"type":"boolean"},
        "tls_force":{"type":"boolean"},
        "tcpmux_passthrough":{"type":"boolean"},
        "heartbeat_timeout_secs":{"type":["integer","null"],"minimum":0,"maximum":86400}
    });
    let materials = json!({
        "auth_token":material(4096),
        "auth_oidc_json":material(262144),
        "tls_cert_pem":material(65536),
        "tls_trusted_ca_pem":material(65536)
    });
    let mut updates = materials.clone();
    updates["tls_key_pem"] = material(65536);
    schemas["CompatFrpSettings"] = settings_view(fields.clone(), &updates);
    schemas["CompatFrpSettingsInput"] = settings_input(
        &[
            "revision",
            "enabled",
            "control",
            "wire_protocol",
            "allow_port_groups",
            "allow_ports",
            "auth_heartbeats",
            "auth_new_work_conns",
            "tcp_mux",
            "tls_force",
            "tcpmux_passthrough",
        ],
        fields,
        updates,
    );
    schemas["CompatFrpMaterials"] = materials_view(materials);
}

/// 定义中微子的端口映射、凭据、设置和材料模式。
fn neutrino(schemas: &mut Value) {
    schemas["CompatNeutrinoCredential"] = object(
        &["license_key", "client_id", "provider_id"],
        json!({
            "license_key":{"type":"string","minLength":1,"maxLength":256},
            "client_id":{"type":"string","maxLength":256},
            "provider_id":{"type":"string","minLength":1,"maxLength":256}
        }),
    );
    schemas["CompatNeutrinoCredential"]["additionalProperties"] = json!(false);
    let mapping = json!({
        "provider_id":{"type":"string","minLength":1},
        "protocol":{"type":"string","enum":["tcp","udp"]},
        "listen_port":port(),
        "target_host":{"type":"string","minLength":1,"maxLength":253},
        "target_port":port(),
        "udp_responses":{"type":"integer","format":"int32","minimum":i32::MIN,"maximum":64,"default":1},
        "udp_timeout_ms":{"type":"integer","format":"int64","minimum":i64::MIN,"maximum":60000,"default":5000}
    });
    schemas["CompatNeutrinoMapping"] = require_all(mapping.clone());
    schemas["InstanceNeutrinoMappingInput"] = object(
        &["protocol", "listen_port", "target_host", "target_port"],
        mapping.clone(),
    );
    schemas["CompatNeutrinoMappingInput"] = object(
        &[
            "provider_id",
            "protocol",
            "listen_port",
            "target_host",
            "target_port",
        ],
        mapping,
    );
    schemas["CompatNeutrinoMappingInput"]["additionalProperties"] = json!(false);
    let settings = json!({
        "revision":revision(),
        "enabled":{"type":"boolean"},
        "legacy_tcp_listener":{"type":"boolean","description":"同时保留上一个版本的中微子专用入口。"},
        "shared_plain":{"type":"boolean","description":"允许在共享控制端口使用明文中微子连接。"},
        "plain_listen":{"type":"string","description":"旧版中微子独立明文入口的 IP 地址与端口。"},
        "tls_listen":nullable("string"),
        "mappings":{"type":"array","maxItems":512,"items":reference("CompatNeutrinoMapping")}
    });
    let materials = json!({
        "credentials":{
            "anyOf":[
                {"type":"array","minItems":1,"maxItems":1024,"items":reference("CompatNeutrinoCredential")},
                {"type":"null"}
            ]
        },
        "tls_cert_pem":material(65536)
    });
    let mut updates = materials.clone();
    updates["tls_key_pem"] = material(65536);
    schemas["CompatNeutrinoSettings"] = settings_view(settings.clone(), &updates);
    let mut input = settings;
    input["mappings"]["items"] = reference("CompatNeutrinoMappingInput");
    schemas["CompatNeutrinoSettingsInput"] =
        settings_input(&["revision", "enabled", "plain_listen"], input, updates);
    schemas["CompatNeutrinoSettingsInput"]["additionalProperties"] = json!(false);
    schemas["CompatNeutrinoMaterials"] = materials_view(materials);
}

/// 将公开设置、当前运行状态和各项材料配置状态组合成摘要响应。
fn settings_view(mut fields: Value, updates: &Value) -> Value {
    fields["shared_tcp"] =
        json!({"type":"string","description":"运行代次的共享 TCP 控制监听地址及端口。"});
    fields["runtime_revision"] = json!({
        "type":["integer","null"],"format":"uint64","minimum":0,
        "description":"运行时最近一次尝试应用的修订号，可能落后于已保存的 revision。首次尝试前为 null。"
    });
    fields["running"] = json!({"type":"boolean","description":"当前是否运行兼容客户端入口。"});
    fields["runtime_error"] = json!({
        "type":["string","null"],"description":"运行时最近一次尝试应用配置的错误信息。"
    });
    if let Some(updates) = updates.as_object() {
        for field in updates.keys() {
            fields[format!("{field}_configured")] = json!({"type":"boolean"});
        }
    }
    require_all(fields)
}

/// 将公开设置与可清除的材料组合成凭据挑战的明文提交数据。
fn settings_input(required: &[&str], mut fields: Value, updates: Value) -> Value {
    if let Value::Object(updates) = updates {
        for (field, mut schema) in updates {
            schema["writeOnly"] = json!(true);
            schema["description"] = json!("省略时保留，传 null 时清除。");
            fields[field] = schema;
        }
    }
    object(required, fields)
}

/// 为显式读取操作添加配置版本，材料缺失时对应字段为 null。
fn materials_view(mut fields: Value) -> Value {
    fields["revision"] = revision();
    require_all(fields)
}

/// 标注响应中的各属性始终存在。
fn require_all(fields: Value) -> Value {
    let required = fields
        .as_object()
        .into_iter()
        .flat_map(|fields| fields.keys());
    json!({"type":"object","required":required.collect::<Vec<_>>(),"properties":fields})
}

/// 描述保存和生成操作使用的配置修订号。
fn revision() -> Value {
    json!({"type":"integer","format":"uint64","minimum":0,"description":"修改时提交最近一次读取的 revision。"})
}

/// 描述可配置的 TCP 或 UDP 端口。
fn port() -> Value {
    json!({"type":"integer","minimum":1,"maximum":65535})
}

/// 描述保存或读取的 UTF-8 配置材料。
fn material(max_bytes: usize) -> Value {
    json!({"type":["string","null"],"minLength":1,"maxLength":max_bytes})
}

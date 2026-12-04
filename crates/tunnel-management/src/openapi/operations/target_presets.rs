//! 账号级常用目的地址与服务端口的管理契约

use crate::openapi::{Access, error, object, reference};
use serde_json::{Value, json};
use tunnel_storage::target_presets::{MAX_PRESET_ENTRIES, MAX_PRESET_LABEL};

pub(super) fn register(document: &mut Value) {
    let label = json!({"type":"string","minLength":1,"maxLength":MAX_PRESET_LABEL});
    let mut address = object(
        &["label", "host"],
        json!({"label":label,"host":{"type":"string","minLength":1,"maxLength":255,
            "description":"IPv4、IPv6 或内网主机名"}}),
    );
    address["additionalProperties"] = json!(false);
    let mut port = object(
        &["label", "port"],
        json!({"label":label,"port":{"type":"integer","minimum":1,"maximum":65535}}),
    );
    port["additionalProperties"] = json!(false);
    let mut presets = object(
        &["revision", "addresses", "ports"],
        json!({
            "revision":{"type":"integer","minimum":0,"maximum":u32::MAX,
                "description":"未保存时为 0，保存时使用最近读取的版本"},
            "addresses":{"type":"array","maxItems":MAX_PRESET_ENTRIES,"items":address},
            "ports":{"type":"array","maxItems":MAX_PRESET_ENTRIES,"items":port}
        }),
    );
    presets["additionalProperties"] = json!(false);
    document["components"]["schemas"]["TargetPresets"] = presets;

    let mut save = Access::AccountWrite.operation(
        "saveTargetPresets",
        "按版本保存当前账号的常用目标",
        &[],
        Some(reference("TargetPresets")),
        reference("TargetPresets"),
    );
    save["responses"]["409"] = error("常用目标已更新，请刷新后重试");
    document["paths"]["/target-presets"] = json!({
        "get":Access::AccountRead.operation("getTargetPresets","读取当前账号的常用目标",&[],None,reference("TargetPresets")),
        "put":save
    });
}

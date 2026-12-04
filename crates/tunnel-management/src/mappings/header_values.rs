//! 对没有编辑权的管理读取隐藏可能包含凭据的自定义头值。

use serde_json::Value;

pub(crate) fn redact_fixed_header_values(rules: &mut Value) {
    if let Some(rules) = rules.as_array_mut() {
        for rule in rules {
            if rule.get("source").and_then(Value::as_str) == Some("fixed")
                && let Some(fields) = rule.as_object_mut()
            {
                fields.remove("value");
            }
        }
    }
}

pub(super) fn redact_mapping_header_values(mapping: &mut Value) {
    if let Some(rules) = mapping.pointer_mut("/target_adapter/request_headers") {
        redact_fixed_header_values(rules);
    }
}

pub(super) fn redact_desired_mapping_header_values(item: &mut Value) {
    if let Some(mapping) = item.get_mut("desired_mapping") {
        redact_mapping_header_values(mapping);
    }
}

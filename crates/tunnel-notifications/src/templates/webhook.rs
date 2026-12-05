//! Webhook 模板先解析为 JSON 对象，再对字符串值替换变量。

use super::{Encoding, Notice, interpolate};
use anyhow::{Result, ensure};
use serde_json::Value;

/// 保留对象结构及非字符串值，在序列化后按实际字节预算控制字符串展开
pub(super) fn render(body: &str, notice: &Notice<'_>, limit: usize) -> Result<String> {
    let mut document: Value = serde_json::from_str(body)
        .map_err(|_| anyhow::anyhow!("Webhook 模板须为合法 JSON 对象"))?;
    ensure!(document.is_object(), "Webhook 模板须为合法 JSON 对象");
    // 先渲染无变量内容的骨架，预算扣除固定 JSON 编码开销
    let mut skeleton = document.clone();
    visit(&mut skeleton, notice, &mut 0)?;
    let fixed = serde_json::to_vec(&skeleton)?.len();
    ensure!(fixed <= limit, "模板已超过长度限制");
    visit(&mut document, notice, &mut (limit - fixed))?;
    Ok(serde_json::to_string(&document)?)
}

fn visit(document: &mut Value, notice: &Notice<'_>, budget: &mut usize) -> Result<()> {
    match document {
        Value::Object(fields) => {
            for (key, value) in fields {
                ensure!(
                    !key.contains("{{") && !key.contains("}}"),
                    "Webhook 模板变量只能写在字符串值中"
                );
                visit(value, notice, budget)?;
            }
        }
        Value::Array(values) => {
            for value in values {
                visit(value, notice, budget)?;
            }
        }
        Value::String(text) => {
            *text = interpolate(text, notice, budget, false, Encoding::JsonString)?;
        }
        _ => {}
    }
    Ok(())
}

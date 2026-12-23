//! WAF 运行时策略文本和摘要辅助函数。

use crate::{Limits, WafMode, WafPolicy};
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::path::Path;

pub(super) fn baseline(limits: &Limits) -> String {
    format!(
        "SecRequestBodyAccess On\nSecResponseBodyAccess On\nSecRequestBodyLimit {}\nSecRequestBodyLimitAction ProcessPartial\nSecResponseBodyLimit {}\nSecResponseBodyLimitAction ProcessPartial\n",
        limits.max_body_bytes, limits.max_body_bytes
    )
}

pub(super) fn enforced_settings(mode: WafMode, limits: &Limits, data_dir: Option<&Path>) -> String {
    let engine = match mode {
        WafMode::Detect => "DetectionOnly",
        WafMode::Block => "On",
    };
    let mut settings = format!(
        "SecRuleEngine {engine}\nSecRequestBodyAccess On\nSecResponseBodyAccess On\nSecRequestBodyLimit {}\nSecRequestBodyLimitAction ProcessPartial\nSecResponseBodyLimit {}\nSecResponseBodyLimitAction ProcessPartial\n",
        limits.max_body_bytes, limits.max_body_bytes
    );
    if let Some(data_dir) = data_dir {
        settings.push_str("SecDataDir ");
        settings.push_str(&data_dir.to_string_lossy());
        settings.push('\n');
    }
    settings
}

pub(super) fn digest_policy(policy: &WafPolicy) -> Result<String> {
    let bytes = serde_json::to_vec(policy).context("编码 WAF 策略摘要失败")?;
    let digest = Sha256::digest(bytes);
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

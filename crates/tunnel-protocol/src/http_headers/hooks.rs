//! 校验由受信 HTTP 钩子写入的请求和响应注解。

use anyhow::{Result, ensure};
use http::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const HEADER_PREFIX: &str = "x-tunnel-hook-";
const MAX_HEADERS_PER_DIRECTION: usize = 8;

/// 受信钩子允许写入的双向头注解，只能使用保留前缀
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HookHeaders {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    request: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    response: BTreeMap<String, String>,
}

impl HookHeaders {
    /// 两个方向均无注解时返回真
    pub fn is_empty(&self) -> bool {
        self.request.is_empty() && self.response.is_empty()
    }

    /// 合并前后两份注解，同名采用后一份，合并校验失败时调用方须丢弃结果
    pub fn extend(&mut self, later: Self) -> Result<()> {
        self.request.extend(later.request);
        self.response.extend(later.response);
        self.validate()
    }

    /// 校验两个方向各自的字段数量和名称、内容边界
    pub fn validate(&self) -> Result<()> {
        for headers in [&self.request, &self.response] {
            ensure!(
                headers.len() <= MAX_HEADERS_PER_DIRECTION,
                "钩子注解数量超限"
            );
            for (name, value) in headers {
                let suffix = name.strip_prefix(HEADER_PREFIX).unwrap_or_default();
                ensure!(
                    !suffix.is_empty()
                        && name.len() <= 64
                        && suffix.bytes().all(|byte| {
                            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                        })
                        && value.len() <= 256
                        && HeaderValue::from_str(value).is_ok(),
                    "钩子注解名称或内容无效"
                );
            }
        }
        Ok(())
    }

    /// 将已校验的请求注解写入转发请求，同名字段被替换
    pub fn apply_request(&self, target: &mut HeaderMap) -> Result<()> {
        insert(target, &self.request)
    }

    /// 将已校验的响应注解写入转发响应，同名字段被替换
    pub fn apply_response(&self, target: &mut HeaderMap) -> Result<()> {
        insert(target, &self.response)
    }
}

fn insert(target: &mut HeaderMap, values: &BTreeMap<String, String>) -> Result<()> {
    for (key, value) in values {
        target.insert(
            HeaderName::from_bytes(key.as_bytes())?,
            HeaderValue::from_str(value)?,
        );
    }
    Ok(())
}

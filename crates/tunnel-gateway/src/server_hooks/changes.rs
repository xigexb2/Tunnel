//! 钩子响应只接受当前事件明确允许的改写字段。

use super::HookFailure;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAX_HEADERS_PER_DIRECTION: usize = 8;
pub(crate) const HEADER_PREFIX: &str = "x-tunnel-hook-";

#[derive(Clone, Copy)]
pub(super) enum Rewrite {
    None,
    Label,
    HttpRegistration,
    HttpAccess,
}

pub(super) struct HookChanges {
    pub(super) label: Option<String>,
    pub(super) headers: HookHeaders,
}

/// 使用专用 HTTP 头命名空间传递扩展注解。
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookHeaders {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) request: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) response: BTreeMap<String, String>,
}

impl HookChanges {
    pub(super) fn validate(self, rewrite: Rewrite) -> Result<Self, HookFailure> {
        if let Some(label) = &self.label
            && (!matches!(rewrite, Rewrite::Label | Rewrite::HttpRegistration)
                || label.trim().is_empty()
                || label.len() > 120
                || label.chars().any(char::is_control))
        {
            return Err(HookFailure::InvalidResponse);
        }
        if !self.headers.is_empty()
            && !matches!(rewrite, Rewrite::HttpRegistration | Rewrite::HttpAccess)
        {
            return Err(HookFailure::InvalidResponse);
        }
        self.headers.validate()?;
        Ok(self)
    }
}

impl HookHeaders {
    pub(super) fn is_empty(&self) -> bool {
        self.request.is_empty() && self.response.is_empty()
    }

    pub(super) fn extend(&mut self, later: Self) -> Result<(), HookFailure> {
        self.request.extend(later.request);
        self.response.extend(later.response);
        self.validate()
    }

    fn validate(&self) -> Result<(), HookFailure> {
        for headers in [&self.request, &self.response] {
            if headers.len() > MAX_HEADERS_PER_DIRECTION {
                return Err(HookFailure::InvalidResponse);
            }
            for (name, value) in headers {
                let suffix = name.strip_prefix(HEADER_PREFIX).unwrap_or_default();
                if suffix.is_empty()
                    || name.len() > 64
                    || !suffix.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
                    || value.len() > 256
                    || HeaderValue::from_str(value).is_err()
                {
                    return Err(HookFailure::InvalidResponse);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn apply_request(&self, target: &mut HeaderMap) -> anyhow::Result<()> {
        insert(target, &self.request)
    }

    pub(crate) fn apply_response(&self, target: &mut HeaderMap) -> anyhow::Result<()> {
        insert(target, &self.response)
    }
}

fn insert(target: &mut HeaderMap, values: &BTreeMap<String, String>) -> anyhow::Result<()> {
    for (key, value) in values {
        target.insert(
            HeaderName::from_bytes(key.as_bytes())?,
            HeaderValue::from_str(value)?,
        );
    }
    Ok(())
}

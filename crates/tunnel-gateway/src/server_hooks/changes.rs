//! 钩子响应只接受当前事件明确允许的改写字段。

use super::HookFailure;
pub(crate) use tunnel_protocol::http_headers::hooks::{HEADER_PREFIX, HookHeaders};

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
        self.headers
            .validate()
            .map_err(|_| HookFailure::InvalidResponse)?;
        Ok(self)
    }
}

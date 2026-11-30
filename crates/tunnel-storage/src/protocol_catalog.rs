//! 持久化内置协议的展示标签，并在同一事务中记录管理员操作

use serde::Serialize;

pub(super) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS protocol_catalog_labels (
    protocol_id VARCHAR(8) PRIMARY KEY, label VARCHAR(60) NOT NULL,
    enabled BIGINT NOT NULL CHECK(enabled IN (0,1))
);
"#;

const IDS: [&str; 8] = [
    "tcp", "udp", "http", "https", "tcpmux", "stcp", "sudp", "xtcp",
];

/// 仅内置协议允许保存展示标签
pub struct ProtocolId(pub(crate) &'static str);

impl ProtocolId {
    pub fn parse(id: &str) -> Option<Self> {
        IDS.into_iter().find(|&known| known == id).map(Self)
    }
}
#[derive(Serialize)]
pub struct ProtocolLabel {
    pub(crate) label: String,
    pub(crate) enabled: bool,
}

impl ProtocolLabel {
    /// 统一去除首尾空白后按 Unicode 字符计数
    pub fn new(label: &str, enabled: bool) -> Option<Self> {
        let trimmed = label.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 60 || label.chars().any(char::is_control)
        {
            return None;
        }
        Some(Self {
            label: trimmed.to_owned(),
            enabled,
        })
    }

    pub fn active_name(&self) -> Option<&str> {
        self.enabled.then_some(self.label.as_str())
    }
}

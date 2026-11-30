//! 委托映射经设备控制入口发布，字段范围在消息类型内固定。

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use uuid::Uuid;

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Edit {
    pub label: String,
    pub target: SocketAddr,
}

impl Edit {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.label.trim().is_empty() && self.label.len() <= 120,
            "映射名称无效"
        );
        crate::validate_target(self.target)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Publish {
    pub path: String,
    pub request_id: Uuid,
    pub expected_revision: i64,
    pub edit: Edit,
}

impl Publish {
    pub fn new(path: String, expected_revision: i64, edit: Edit) -> Self {
        Self {
            path,
            request_id: Uuid::new_v4(),
            expected_revision,
            edit,
        }
    }

    pub fn validate(&self) -> Result<()> {
        crate::validate_path(&self.path)?;
        ensure!(
            !self.request_id.is_nil() && self.expected_revision >= 0,
            "映射配置基线无效"
        );
        self.edit.validate()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rejection {
    Forbidden,
    Conflict,
    Invalid,
    Unavailable,
}

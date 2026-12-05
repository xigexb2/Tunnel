//! 映射版本下发与确认只在双方声明能力的主控制连接使用。

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const CAPABILITY_HEADER: &str = "x-xigexb-config-snapshot";
pub const MAPPING_ASSIGNMENT_HEADER: &str = "x-xigexb-mapping-assignment";
pub const WORK_REVISION_HEADER: &str = "x-xigexb-work-revision";

/// 工作票据固定签发时的已生效配置及提供端控制会话。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkRevision {
    pub revision: i64,
    pub generation: Uuid,
}

/// 单次票据及可选的版本约束，提供端须在转发前完成绑定
#[derive(Clone, Copy)]
pub struct WorkBinding {
    pub ticket: Uuid,
    pub revision: Option<WorkRevision>,
}

impl WorkBinding {
    /// 仅从两种绑定请求提取票据及版本，其他请求返回 `None`
    pub fn from_request(request: crate::Request) -> Option<Self> {
        match request {
            crate::Request::Bind { ticket } => Some(Self {
                ticket,
                revision: None,
            }),
            crate::Request::BindVersioned { ticket, revision } => Some(Self {
                ticket,
                revision: Some(revision),
            }),
            _ => None,
        }
    }

    /// 按是否携带配置修订选择线上请求类型
    pub fn request(self) -> crate::Request {
        match self.revision {
            Some(revision) => crate::Request::BindVersioned {
                ticket: self.ticket,
                revision,
            },
            None => crate::Request::Bind {
                ticket: self.ticket,
            },
        }
    }
}

/// 用操作编号与配置修订关联网关命令和设备确认
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub operation_id: Uuid,
    pub revision: i64,
}

/// 配置准备、提交和当前快照安装三类下发命令
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Prepare {
        version: Version,
        target: String,
    },
    Commit {
        version: Version,
    },
    Install {
        version: Version,
        path: String,
        target: Option<String>,
    },
}

impl Command {
    /// 取得确认消息应原样回传的版本
    pub fn version(&self) -> Version {
        match self {
            Self::Prepare { version, .. }
            | Self::Commit { version }
            | Self::Install { version, .. } => *version,
        }
    }

    /// 返回命令成功执行所对应的确认阶段
    pub fn expected_stage(&self) -> Stage {
        match self {
            Self::Prepare { .. } => Stage::Prepared,
            Self::Commit { .. } | Self::Install { .. } => Stage::Applied,
        }
    }
}

/// 客户端报告已准备、已生效或拒绝，准备成功不代表已经切换
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Prepared,
    Applied,
    Rejected,
}

/// 设备对指定修订的处理结果
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ack {
    pub version: Version,
    pub stage: Stage,
}

//! 映射版本下发与确认只在双方声明能力的主控制连接使用。

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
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

#[derive(Clone, Copy)]
pub struct WorkBinding {
    pub ticket: Uuid,
    pub revision: Option<WorkRevision>,
}

impl WorkBinding {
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

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub operation_id: Uuid,
    pub revision: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Prepare {
        version: Version,
        target: SocketAddr,
    },
    Commit {
        version: Version,
    },
    Install {
        version: Version,
        path: String,
        target: Option<SocketAddr>,
    },
}

impl Command {
    pub fn version(&self) -> Version {
        match self {
            Self::Prepare { version, .. }
            | Self::Commit { version }
            | Self::Install { version, .. } => *version,
        }
    }

    pub fn expected_stage(&self) -> Stage {
        match self {
            Self::Prepare { .. } => Stage::Prepared,
            Self::Commit { .. } | Self::Install { .. } => Stage::Applied,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Prepared,
    Applied,
    Rejected,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ack {
    pub version: Version,
    pub stage: Stage,
}

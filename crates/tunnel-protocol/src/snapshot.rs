//! 映射版本下发与确认只在双方声明能力的主控制连接使用。

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use uuid::Uuid;

pub const CAPABILITY_HEADER: &str = "x-xigexb-config-snapshot";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub operation_id: Uuid,
    pub revision: i64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Prepare {
        version: Version,
        target: SocketAddr,
    },
    Commit {
        version: Version,
    },
}

impl Command {
    pub fn version(self) -> Version {
        match self {
            Self::Prepare { version, .. } | Self::Commit { version } => version,
        }
    }

    pub fn expected_stage(self) -> Stage {
        match self {
            Self::Prepare { .. } => Stage::Prepared,
            Self::Commit { .. } => Stage::Applied,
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

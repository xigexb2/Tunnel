//! 由设备作用域、连接角色和会话代次生成准确的 MQTT 主题

use anyhow::{Result, ensure};
use uuid::Uuid;

/// 客户端和网关共同使用的主题命名范围
#[derive(Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerTopics {
    /// 部署命名空间，对应 MQTT 主题中的单一级别
    pub namespace: String,
    /// 命名空间内的设备标识，对应 MQTT 主题中的单一级别
    pub device: String,
}

#[derive(Clone, Copy)]
pub(crate) enum Role {
    Client,
    Server,
}

pub(crate) struct Topics {
    pub incoming: String,
    pub outgoing: String,
}

impl PeerTopics {
    /// 校验两个主题级别的 ASCII 长度和字符范围
    pub fn validate(&self) -> Result<()> {
        ensure!(
            valid_level(&self.namespace) && valid_level(&self.device),
            "MQTT 命名空间和客户端标识须由 1–80 个 ASCII 字母、数字、连字符或下划线组成"
        );
        Ok(())
    }

    /// 按角色确定收发方向，省略代次时生成引导主题
    pub(crate) fn pair(&self, role: Role, generation: Option<Uuid>) -> Topics {
        let level = match generation {
            Some(id) => format!("session/{}", id.simple()),
            None => "bootstrap".to_owned(),
        };
        let base = format!(
            "xigexb/tunnel/v1/{}/{}/{}",
            self.namespace, self.device, level
        );
        let (incoming, outgoing) = match role {
            Role::Client => ("down", "up"),
            Role::Server => ("up", "down"),
        };
        Topics {
            incoming: format!("{base}/{incoming}"),
            outgoing: format!("{base}/{outgoing}"),
        }
    }
}

fn valid_level(level: &str) -> bool {
    (1..=80).contains(&level.len())
        && level
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

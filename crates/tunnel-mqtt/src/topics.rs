use anyhow::{Result, ensure};
use uuid::Uuid;

#[derive(Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerTopics {
    pub namespace: String,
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
    pub fn validate(&self) -> Result<()> {
        ensure!(
            valid_level(&self.namespace) && valid_level(&self.device),
            "MQTT 命名空间和客户端标识须由 1–80 个 ASCII 字母、数字、连字符或下划线组成"
        );
        Ok(())
    }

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

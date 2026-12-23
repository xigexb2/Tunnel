//! WAF worker 使用的有界 JSON 帧协议。

use crate::{Decision, Finding, Header, Limits, WafMode};
use anyhow::{Context, Result, ensure};
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PROTOCOL_VERSION: u8 = 2;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WorkerRequest {
    pub method: String,
    pub path: String,
    pub protocol: String,
    pub headers: Vec<Header>,
    #[serde(with = "base64_bytes")]
    pub body: Vec<u8>,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    pub server_addr: Option<String>,
    pub server_port: Option<u16>,
    pub response: Option<WorkerResponse>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WorkerResponse {
    pub status: u16,
    pub protocol: String,
    pub headers: Vec<Header>,
    #[serde(with = "base64_bytes")]
    pub body: Vec<u8>,
}

mod base64_bytes {
    use super::STANDARD;
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD.encode(value))
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        STANDARD
            .decode(encoded.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum WorkerCommand {
    Inspect {
        version: u8,
        request: Box<WorkerRequest>,
    },
    Reload {
        version: u8,
        mode: WafMode,
        limits: Limits,
        seclang: String,
    },
    Ping {
        version: u8,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum WorkerDecision {
    Allow,
    Detect(Vec<Finding>),
    Block(Vec<Finding>),
}

impl From<Decision> for WorkerDecision {
    fn from(value: Decision) -> Self {
        match value {
            Decision::Allow => Self::Allow,
            Decision::Detect(findings) => Self::Detect(findings),
            Decision::Block(findings) => Self::Block(findings),
        }
    }
}

impl From<WorkerDecision> for Decision {
    fn from(value: WorkerDecision) -> Self {
        match value {
            WorkerDecision::Allow => Self::Allow,
            WorkerDecision::Detect(findings) => Self::Detect(findings),
            WorkerDecision::Block(findings) => Self::Block(findings),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum WorkerReply {
    Decision {
        version: u8,
        #[serde(default)]
        policy_digest: String,
        decision: WorkerDecision,
    },
    Reloaded {
        version: u8,
        #[serde(default)]
        policy_digest: String,
    },
    Pong {
        version: u8,
        #[serde(default)]
        policy_digest: String,
    },
    Error {
        version: u8,
        message: String,
    },
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) async fn read_frame<R>(reader: &mut R, max_frame: usize) -> Result<Option<Vec<u8>>>
where
    R: AsyncRead + Unpin,
{
    let mut length = [0_u8; 4];
    match reader.read_exact(&mut length).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let length = usize::try_from(u32::from_be_bytes(length)).context("WAF worker 帧长度无效")?;
    ensure!(
        length > 0 && length <= max_frame,
        "WAF worker 帧超过长度限制"
    );
    let mut payload = vec![0_u8; length];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) async fn write_frame<W, T>(writer: &mut W, value: &T, max_frame: usize) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(value).context("编码 WAF worker 消息失败")?;
    ensure!(payload.len() <= max_frame, "WAF worker 响应超过长度限制");
    let length = u32::try_from(payload.len()).context("WAF worker 帧长度溢出")?;
    writer.write_all(&length.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

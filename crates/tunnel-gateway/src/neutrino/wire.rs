//! Neutrino Proxy 2.0.3 帧格式和增量编解码

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    ops::{Deref, DerefMut},
    sync::Arc,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Duration, Instant, timeout_at},
};

pub const TYPE_HEARTBEAT: u8 = 0x01;
pub const TYPE_AUTH: u8 = 0x02;
pub const TYPE_CONNECT: u8 = 0x03;
pub const TYPE_DISCONNECT: u8 = 0x04;
pub const TYPE_TRANSFER: u8 = 0x05;
pub const TYPE_ERROR: u8 = 0x06;
pub const TYPE_UDP_CONNECT: u8 = 0x08;
pub const TYPE_UDP_DISCONNECT: u8 = 0x09;
pub const TYPE_UDP_TRANSFER: u8 = 0x10;

/// 上游 Netty 帧长度上限，包含四字节长度前缀
pub const DEFAULT_MAX_FRAME_LENGTH: usize = 2 * 1024 * 1024;
const LENGTH_PREFIX: usize = 4;
const FIXED_BODY_LENGTH: usize = 1 + 8 + 4;
const HEADER_LENGTH: usize = LENGTH_PREFIX + FIXED_BODY_LENGTH;
const FRAME_TIMEOUT: Duration = Duration::from_secs(20);

pub(super) fn validate_frame_limit(max_frame_length: usize) -> Result<()> {
    ensure!(
        (HEADER_LENGTH..=DEFAULT_MAX_FRAME_LENGTH).contains(&max_frame_length),
        "中微子最大帧长度必须介于 {HEADER_LENGTH} 和 {DEFAULT_MAX_FRAME_LENGTH} 字节之间"
    );
    Ok(())
}

/// Neutrino 线协议消息。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyMessage {
    pub message_type: u8,
    pub serial_number: i64,
    pub info: String,
    pub data: Vec<u8>,
}

impl ProxyMessage {
    pub fn new(message_type: u8) -> Self {
        Self {
            message_type,
            serial_number: 0,
            info: String::new(),
            data: Vec::new(),
        }
    }

    pub fn heartbeat() -> Self {
        Self::new(TYPE_HEARTBEAT)
    }

    pub fn auth(license_key: &str, client_id: &str) -> Self {
        let mut message = Self::new(TYPE_AUTH);
        message.info = if client_id.is_empty() {
            license_key.to_owned()
        } else {
            format!("{license_key},{client_id}")
        };
        message
    }

    pub fn auth_result(code: i32, message: &str, license_key: &str) -> Result<Self> {
        let info = serde_json::to_string(&AuthResult {
            code,
            msg: message,
            license_key,
        })?;
        Ok(Self {
            message_type: TYPE_AUTH,
            serial_number: 0,
            info,
            data: Vec::new(),
        })
    }

    pub fn error(code: i32, message: &str, detail: &str) -> Result<Self> {
        let info = serde_json::to_string(&ErrorResult {
            code,
            msg: message,
            info: detail,
        })?;
        Ok(Self {
            message_type: TYPE_ERROR,
            serial_number: 0,
            info,
            data: Vec::new(),
        })
    }
}

#[derive(Serialize)]
struct AuthResult<'a> {
    code: i32,
    msg: &'a str,
    #[serde(rename = "licenseKey")]
    license_key: &'a str,
}

#[derive(Serialize)]
struct ErrorResult<'a> {
    code: i32,
    msg: &'a str,
    info: &'a str,
}

/// 解析中微子 UDP 消息中的 JSON 信息。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UdpBaseInfo {
    #[serde(rename = "visitorId")]
    pub visitor_id: String,
    #[serde(rename = "visitorIp")]
    pub visitor_ip: Option<String>,
    #[serde(rename = "visitorPort")]
    pub visitor_port: Option<i32>,
    #[serde(rename = "serverPort")]
    pub server_port: i32,
    #[serde(rename = "targetIp")]
    pub target_ip: String,
    #[serde(rename = "targetPort")]
    pub target_port: i32,
    #[serde(rename = "proxyResponses")]
    pub proxy_responses: Option<i32>,
    #[serde(rename = "proxyTimeoutMs")]
    pub proxy_timeout_ms: Option<i64>,
}

/// 已读取的消息，持有载荷占用的共享字节预算
pub struct InboundMessage {
    message: ProxyMessage,
    _permit: Option<OwnedSemaphorePermit>,
}

impl Deref for InboundMessage {
    type Target = ProxyMessage;

    fn deref(&self) -> &Self::Target {
        &self.message
    }
}

impl DerefMut for InboundMessage {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.message
    }
}

/// 保存部分读取的帧和预算，供被 `select!` 取消的读取继续使用
#[derive(Default)]
pub(super) struct FrameDecoder {
    header: [u8; HEADER_LENGTH],
    header_read: usize,
    deadline: Option<Instant>,
    payload: Option<PendingPayload>,
    failed: bool,
}

struct PendingPayload {
    info: Vec<u8>,
    data: Vec<u8>,
    info_read: usize,
    data_read: usize,
    permit: Option<OwnedSemaphorePermit>,
}

impl FrameDecoder {
    pub(super) async fn read<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        max_frame_length: usize,
        budget: Option<&Arc<Semaphore>>,
    ) -> Result<InboundMessage> {
        ensure!(!self.failed, "中微子帧解码已经终止");
        let deadline = match self.deadline {
            Some(deadline) => deadline,
            None => {
                self.header_read = read_some(reader, &mut self.header)
                    .await
                    .context("读取中微子帧头")?;
                let deadline = Instant::now() + FRAME_TIMEOUT;
                self.deadline = Some(deadline);
                deadline
            }
        };
        let result = timeout_at(deadline, self.finish(reader, max_frame_length, budget))
            .await
            .context("读取中微子帧超时")
            .and_then(std::convert::identity);
        self.failed = result.is_err();
        self.header_read = 0;
        self.deadline = None;
        self.payload = None;
        result
    }

    async fn finish<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        max_frame_length: usize,
        budget: Option<&Arc<Semaphore>>,
    ) -> Result<InboundMessage> {
        read_remaining(
            reader,
            &mut self.header[..LENGTH_PREFIX],
            &mut self.header_read,
        )
        .await
        .context("读取中微子帧长度")?;
        let body_length = u32::from_be_bytes(self.header[..LENGTH_PREFIX].try_into()?) as usize;
        ensure!(body_length >= FIXED_BODY_LENGTH, "中微子帧长度不足");
        ensure!(
            body_length <= max_frame_length - LENGTH_PREFIX,
            "中微子帧超过长度上限"
        );
        read_remaining(reader, &mut self.header, &mut self.header_read)
            .await
            .context("读取中微子帧头")?;
        let info_length = u32::from_be_bytes(self.header[13..17].try_into()?) as usize;
        let payload_length = body_length - FIXED_BODY_LENGTH;
        ensure!(info_length <= payload_length, "中微子 info 长度无效");

        if self.payload.is_none() {
            // 从帧头确定开销后先申请预算，再分配载荷内存
            let permit = match budget {
                Some(budget) if payload_length != 0 => Some(
                    budget
                        .clone()
                        .acquire_many_owned(u32::try_from(payload_length)?)
                        .await
                        .context("申请中微子帧读取预算")?,
                ),
                _ => None,
            };
            self.payload = Some(PendingPayload {
                info: vec![0; info_length],
                data: vec![0; payload_length - info_length],
                info_read: 0,
                data_read: 0,
                permit,
            });
        }
        let payload = self.payload.as_mut().context("中微子帧载荷未初始化")?;
        read_remaining(reader, &mut payload.info, &mut payload.info_read)
            .await
            .context("读取中微子帧 info")?;
        read_remaining(reader, &mut payload.data, &mut payload.data_read)
            .await
            .context("读取中微子帧数据")?;
        let payload = self.payload.take().context("中微子帧载荷未初始化")?;
        Ok(InboundMessage {
            message: ProxyMessage {
                message_type: self.header[4],
                serial_number: i64::from_be_bytes(self.header[5..13].try_into()?),
                info: String::from_utf8(payload.info).context("中微子 info 不是 UTF-8")?,
                data: payload.data,
            },
            _permit: payload.permit,
        })
    }
}

async fn read_remaining<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut [u8],
    filled: &mut usize,
) -> Result<()> {
    while *filled < buffer.len() {
        *filled += read_some(reader, &mut buffer[*filled..]).await?;
    }
    Ok(())
}

async fn read_some<R: AsyncRead + Unpin>(reader: &mut R, buffer: &mut [u8]) -> Result<usize> {
    let read = reader.read(buffer).await?;
    if read == 0 {
        return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
    }
    Ok(read)
}

/// 读取单帧。需要在取消后继续读取的连接使用 `NeutrinoReader`
pub async fn read_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_frame_length: usize,
) -> Result<ProxyMessage> {
    validate_frame_limit(max_frame_length)?;
    let frame = FrameDecoder::default()
        .read(reader, max_frame_length, None)
        .await?;
    Ok(frame.message)
}

/// 按中微子默认长度上限写入一帧
pub async fn write_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &ProxyMessage,
) -> Result<()> {
    write_with_limit(writer, message, DEFAULT_MAX_FRAME_LENGTH).await
}

pub(super) async fn write_with_limit<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &ProxyMessage,
    max_frame_length: usize,
) -> Result<()> {
    let info = message.info.as_bytes();
    let frame_length = HEADER_LENGTH
        .checked_add(info.len())
        .and_then(|length| length.checked_add(message.data.len()))
        .context("中微子帧长度溢出")?;
    ensure!(frame_length <= max_frame_length, "中微子帧超过长度上限");

    let mut header = [0; HEADER_LENGTH];
    header[..4].copy_from_slice(&u32::try_from(frame_length - LENGTH_PREFIX)?.to_be_bytes());
    header[4] = message.message_type;
    header[5..13].copy_from_slice(&message.serial_number.to_be_bytes());
    header[13..17].copy_from_slice(&u32::try_from(info.len())?.to_be_bytes());
    writer.write_all(&header).await?;
    writer.write_all(info).await?;
    writer.write_all(&message.data).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn round_trip_message() {
        let (mut left, mut right) = duplex(4096);
        let expected = ProxyMessage {
            message_type: TYPE_TRANSFER,
            serial_number: 42,
            info: "visitor".to_owned(),
            data: b"payload".to_vec(),
        };
        let to_send = expected.clone();
        let sender = tokio::spawn(async move { write_message(&mut left, &to_send).await });
        let actual = read_message(&mut right, DEFAULT_MAX_FRAME_LENGTH)
            .await
            .unwrap();
        sender.await.unwrap().unwrap();
        assert_eq!(actual, expected);
    }
}

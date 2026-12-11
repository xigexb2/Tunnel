//! FRP v1 和 v2 字节帧编码

use bytes::{Buf, BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::messages::{MessageType, decode_json, encode_json};
use crate::{Error, Message, WireProtocol};

/// 上游 v1 JSON 解码器接受的消息负载上限
pub(crate) const MAX_V1_PAYLOAD: usize = 10 * 1024;
/// 上游 v2 帧负载上限
pub(crate) const MAX_V2_PAYLOAD: usize = 64 * 1024;
/// 普通 v2 消息帧编号
pub(crate) const V2_MESSAGE: u16 = 16;

/// 从流中补齐指定字节数，保留取消前已经读入的字节
pub(crate) async fn fill(
    stream: &mut (impl AsyncRead + Unpin),
    buffer: &mut BytesMut,
    length: usize,
) -> Result<(), Error> {
    while buffer.len() < length {
        let remaining = length - buffer.len();
        buffer.reserve(remaining);
        if stream
            .read_buf(&mut (&mut *buffer).limit(remaining))
            .await?
            == 0
        {
            return if buffer.is_empty() {
                Err(Error::Closed)
            } else {
                Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into())
            };
        }
    }
    Ok(())
}

/// 解码一条 v1 或 v2 消息，保留此前读入的部分消息
pub(crate) async fn read_message(
    stream: &mut (impl AsyncRead + Unpin),
    buffer: &mut BytesMut,
    protocol: WireProtocol,
) -> Result<Message, Error> {
    match protocol {
        WireProtocol::V1 => {
            fill(stream, buffer, 9).await?;
            let ty = buffer[0];
            let length = u64::from_be_bytes(buffer[1..9].try_into().expect("v1 长度字段"));
            if length > MAX_V1_PAYLOAD as u64 {
                return Err(Error::FrameTooLarge(
                    usize::try_from(length).unwrap_or(usize::MAX),
                ));
            }
            fill(stream, buffer, 9 + length as usize).await?;
            let packet = buffer.split_to(9 + length as usize);
            decode_json(
                MessageType::from_v1(ty).ok_or(Error::UnknownV1Type(ty))?,
                &packet[9..],
            )
        }
        WireProtocol::V2 => {
            let (ty, payload) = read_v2_frame(stream, buffer).await?;
            decode_v2_message(ty, &payload)
        }
    }
}

/// 从 v2 消息帧提取消息编号并解码其 JSON
pub(crate) fn decode_v2_message(ty: u16, payload: &[u8]) -> Result<Message, Error> {
    if ty != V2_MESSAGE || payload.len() < 2 {
        return Err(Error::MessageTypeMismatch);
    }
    let message_type = u16::from_be_bytes([payload[0], payload[1]]);
    decode_json(
        MessageType::from_v2(message_type).ok_or(Error::UnknownV2Type(message_type))?,
        &payload[2..],
    )
}

/// 读取一个 v2 帧，在分配前检查长度及标志
pub(crate) async fn read_v2_frame(
    stream: &mut (impl AsyncRead + Unpin),
    buffer: &mut BytesMut,
) -> Result<(u16, BytesMut), Error> {
    fill(stream, buffer, 8).await?;
    let ty = u16::from_be_bytes([buffer[0], buffer[1]]);
    let flags = u16::from_be_bytes([buffer[2], buffer[3]]);
    if flags != 0 {
        return Err(Error::UnsupportedFlags(flags));
    }
    let length = u32::from_be_bytes(buffer[4..8].try_into().expect("v2 长度字段")) as usize;
    if length > MAX_V2_PAYLOAD {
        return Err(Error::FrameTooLarge(length));
    }
    fill(stream, buffer, 8 + length).await?;
    let mut packet = buffer.split_to(8 + length);
    packet.advance(8);
    Ok((ty, packet))
}

/// 写入并刷新一条 v1 或 v2 消息
pub(crate) async fn write_message(
    stream: &mut (impl AsyncWrite + Unpin),
    protocol: WireProtocol,
    message: &Message,
) -> Result<(), Error> {
    let (ty, json) = encode_json(message)?;
    match protocol {
        WireProtocol::V1 => {
            if json.len() > MAX_V1_PAYLOAD {
                return Err(Error::FrameTooLarge(json.len()));
            }
            let mut header = [0; 9];
            header[0] = ty.v1();
            header[1..].copy_from_slice(&(json.len() as u64).to_be_bytes());
            stream.write_all(&header).await?;
            stream.write_all(&json).await?;
            stream.flush().await?;
            Ok(())
        }
        WireProtocol::V2 => {
            let mut payload = Vec::with_capacity(2 + json.len());
            payload.extend_from_slice(&ty.v2().to_be_bytes());
            payload.extend_from_slice(&json);
            write_v2_frame(stream, V2_MESSAGE, &payload).await
        }
    }
}

/// 写入并刷新一个 v2 帧
pub(crate) async fn write_v2_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    ty: u16,
    payload: &[u8],
) -> Result<(), Error> {
    if payload.len() > MAX_V2_PAYLOAD {
        return Err(Error::FrameTooLarge(payload.len()));
    }
    let mut header = [0; 8];
    header[..2].copy_from_slice(&ty.to_be_bytes());
    header[4..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    stream.write_all(&header).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

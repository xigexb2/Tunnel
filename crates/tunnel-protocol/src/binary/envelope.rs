//! 隧道信令帧统一校验角色、顺序、长度与完整性。

use anyhow::{Result, ensure};

const HEAD: [u8; 2] = [0xa9, 0xb8];
const TAIL: [u8; 2] = [0xc3, 0xd7];
const VERSION: u8 = 1;
const CONTROL_WORD: u8 = 0;
const PAYLOAD_OFFSET: usize = 10;
const CHECKSUM_BYTES: usize = 4;

/// 帧头、元数据、校验和与帧尾的固定字节数
pub const OVERHEAD: usize = PAYLOAD_OFFSET + CHECKSUM_BYTES + TAIL.len();
pub const MAX_PAYLOAD: usize = crate::MAX_FRAME - OVERHEAD;

/// 与当前连接用途绑定的协议标识，占版本组合字节的低四位
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Protocol {
    Control = 1,
    Relay = 2,
    Visitor = 3,
}

/// CRC 覆盖版本与协议合并字节至载荷末尾，帧头和帧尾独立校验
///
/// 长度使用 24 位大端编码，CRC 用于检错，认证由底层安全连接承担
pub fn encode(protocol: Protocol, sequence: u16, command: u8, payload: &[u8]) -> Result<Vec<u8>> {
    ensure!(payload.len() <= MAX_PAYLOAD, "隧道帧载荷过大");
    let mut envelope = Vec::with_capacity(OVERHEAD + payload.len());
    let length = (payload.len() as u32).to_be_bytes();
    envelope.extend_from_slice(&HEAD);
    envelope.push((VERSION << 4) | protocol as u8);
    envelope.push(CONTROL_WORD);
    envelope.extend_from_slice(&sequence.to_be_bytes());
    envelope.push(command);
    envelope.extend_from_slice(&length[1..]);
    envelope.extend_from_slice(payload);
    let checksum = crc32fast::hash(&envelope[HEAD.len()..]);
    envelope.extend_from_slice(&checksum.to_be_bytes());
    envelope.extend_from_slice(&TAIL);
    Ok(envelope)
}

/// 解码成功后借用原始载荷，由当前角色继续校验命令并解码消息。
pub fn decode(envelope: &[u8], protocol: Protocol, sequence: u16) -> Result<(u8, &[u8])> {
    ensure!(
        (OVERHEAD..=crate::MAX_FRAME).contains(&envelope.len()),
        "隧道帧长度无效"
    );
    ensure!(
        envelope.starts_with(&HEAD) && envelope.ends_with(&TAIL),
        "隧道帧头或帧尾无效"
    );
    let version_and_protocol = envelope[2];
    ensure!(version_and_protocol >> 4 == VERSION, "隧道帧版本不支持");
    ensure!(
        version_and_protocol & 0x0f == protocol as u8,
        "隧道帧协议不匹配"
    );
    ensure!(envelope[3] == CONTROL_WORD, "隧道帧控制字无效");
    let received = u16::from_be_bytes([envelope[4], envelope[5]]);
    ensure!(received == sequence, "隧道帧序号不匹配");

    let length = u32::from_be_bytes([0, envelope[7], envelope[8], envelope[9]]) as usize;
    ensure!(envelope.len() == OVERHEAD + length, "隧道帧载荷长度不匹配");
    let payload_end = PAYLOAD_OFFSET + length;
    let checksum =
        u32::from_be_bytes(envelope[payload_end..payload_end + CHECKSUM_BYTES].try_into()?);
    ensure!(
        crc32fast::hash(&envelope[HEAD.len()..payload_end]) == checksum,
        "隧道帧 CRC32 校验失败"
    );
    Ok((envelope[6], &envelope[PAYLOAD_OFFSET..payload_end]))
}

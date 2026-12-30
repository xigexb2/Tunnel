//! 识别 MongoDB 驱动通过 OP_MSG 或 OP_QUERY 发送的初始握手命令。
//!
//! 创建时间：2026-12-30T13:03:34+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, LIMIT, verdict};

pub(super) fn classify(data: &[u8]) -> Decision {
    let Some(length) = le32(data) else {
        return Decision::NeedMore;
    };
    if !(32..=LIMIT).contains(&length) {
        return Decision::Reject;
    }
    let Some(header) = data.first_chunk::<16>() else {
        return Decision::NeedMore;
    };
    let opcode = le32(&header[12..]);
    if header[8..12] != [0; 4] || !matches!(opcode, Some(2004 | 2013)) {
        return Decision::Reject;
    }
    let Some(body) = data.get(16..length) else {
        return Decision::NeedMore;
    };
    verdict(handshake(opcode == Some(2013), body).is_some())
}

fn le32(data: &[u8]) -> Option<usize> {
    usize::try_from(u32::from_le_bytes(*data.first_chunk()?)).ok()
}

fn handshake(modern: bool, mut body: &[u8]) -> Option<()> {
    let flags = le32(body.split_off(..4)?)?;
    if modern {
        // 握手只需一个命令文档，校验和标志置位时从文档边界排除尾部四字节。
        if flags & !0x10001 != 0 || *body.split_off_first()? != 0 {
            return None;
        }
        if flags & 1 != 0 {
            body = body.get(..body.len().checked_sub(4)?)?;
        }
    } else if flags & !0x04 != 0
        || cstring(&mut body)? != "admin.$cmd"
        || le32(body.split_off(..4)?)? != 0
        || !matches!(le32(body.split_off(..4)?), Some(1 | 0xffffffff))
    {
        return None;
    }
    document(&mut body, 0)?;
    body.is_empty().then_some(())
}

fn cstring<'a>(data: &mut &'a [u8]) -> Option<&'a str> {
    let index = data.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&data.split_off(..index + 1)?[..index]).ok()
}

/// 检查完整 BSON 字段边界与嵌套文档。握手元数据层级很浅，限制深度保护线程栈。
fn document(data: &mut &[u8], depth: u8) -> Option<()> {
    let length = le32(data)?;
    if length < 5 || depth > 12 {
        return None;
    }
    let mut fields = data.split_off(..length)?.get(4..)?.strip_suffix(&[0])?;
    if depth == 0 {
        let kind = *fields.split_off_first()?;
        let name = cstring(&mut fields)?;
        if !name.eq_ignore_ascii_case("hello") && !name.eq_ignore_ascii_case("ismaster") {
            return None;
        }
        let affirmative = match kind {
            0x01 => fields.split_off(..8)? == 1.0_f64.to_le_bytes(),
            0x08 => *fields.split_off_first()? == 1,
            0x10 => fields.split_off(..4)? == 1_i32.to_le_bytes(),
            0x12 => fields.split_off(..8)? == 1_i64.to_le_bytes(),
            _ => false,
        };
        if !affirmative {
            return None;
        }
    }
    while let Some(&kind) = fields.split_off_first() {
        cstring(&mut fields)?;
        match kind {
            0x01 | 0x09 | 0x11 | 0x12 => {
                fields.split_off(..8)?;
            }
            0x02 => {
                let len = le32(fields.split_off(..4)?)?;
                std::str::from_utf8(fields.split_off(..len)?.strip_suffix(&[0])?).ok()?;
            }
            0x03 | 0x04 => document(&mut fields, depth + 1)?,
            0x05 => {
                let len = le32(fields.split_off(..4)?)?;
                fields.split_off_first()?;
                fields.split_off(..len)?;
            }
            0x07 => {
                fields.split_off(..12)?;
            }
            0x08 if *fields.split_off_first()? <= 1 => {}
            0x0a => {}
            0x10 => {
                fields.split_off(..4)?;
            }
            0x13 => {
                fields.split_off(..16)?;
            }
            _ => return None,
        }
    }
    Some(())
}

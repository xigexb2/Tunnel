//! 识别 LDAP 明文请求的 BER 外层消息、操作类型及必要字段，不保存凭据。
//!
//! 创建时间：2026-12-30T13:02:49+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::super::MAX_PREFIX;
use super::{Decision, verdict};

/// 仅在外层序列完整后解析一次内部字段，避免按拆包次数反复扫描属性。
pub(super) fn classify(data: &[u8]) -> Decision {
    let mut fields = &data[1..];
    let size = match length(&mut fields) {
        Ok(n) => n,
        Err(decision) => return decision,
    };
    if size < 5 || size > MAX_PREFIX - (data.len() - fields.len()) {
        return Decision::Reject;
    }
    let Some(message) = fields.get(..size) else {
        return Decision::NeedMore;
    };
    verdict(request(message).is_some())
}

/// RFC 4511 仅允许确定长度，长格式不足时等待后续字节。
fn length(bytes: &mut &[u8]) -> Result<usize, Decision> {
    let lead = *bytes.split_off_first().ok_or(Decision::NeedMore)?;
    match lead {
        0..=127 => Ok(usize::from(lead)),
        0x81..=0x84 => {
            let digits = bytes
                .split_off(..usize::from(lead & 127))
                .ok_or(Decision::NeedMore)?;
            Ok(digits
                .iter()
                .fold(0, |n, &byte| n * 256 + usize::from(byte)))
        }
        _ => Err(Decision::Reject),
    }
}

/// 从已完整的父容器内读取标签和内容，子长度越界直接拒绝。
fn take<'a>(fields: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let tag = *fields.split_off_first()?;
    let len = length(fields).ok()?;
    Some((tag, fields.split_off(..len)?))
}

/// 校验固定标签，返回借用的值。
fn field<'a>(fields: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let (kind, value) = take(fields)?;
    (tag == kind).then_some(value)
}

/// LDAP 的消息标识及限制值均为非负 31 位整数。
fn integer(value: &[u8]) -> Option<u32> {
    if value.is_empty()
        || value.len() > 4
        || value[0] >= 128
        || (value.len() > 1 && value[0] == 0 && value[1] < 128)
    {
        return None;
    }
    Some(value.iter().fold(0, |n, &b| n * 256 + u32::from(b)))
}

/// 校验客户端操作，消息尾部只允许可选的控制项列表。
fn request(mut message: &[u8]) -> Option<()> {
    (integer(field(&mut message, 2)?)? != 0).then_some(())?;
    let (op, mut body) = take(&mut message)?;
    match op {
        0x60 => bind(&mut body)?,
        0x42 => {}
        0x63 => search(&mut body)?,
        0x66 | 0x68 | 0x6e => {
            field(&mut body, 4)?;
            (!field(&mut body, 0x30)?.is_empty()).then_some(())?;
        }
        0x4a => {
            (!std::str::from_utf8(body).ok()?.is_empty()).then_some(())?;
            body = &[];
        }
        0x6c => {
            field(&mut body, 4)?;
            field(&mut body, 4)?;
            boolean(&mut body)?;
            if !body.is_empty() {
                field(&mut body, 0x80)?;
            }
        }
        0x50 => {
            (integer(body)? != 0).then_some(())?;
            body = &[];
        }
        0x77 => {
            let oid = field(&mut body, 0x80)?;
            (oid.contains(&b'.')
                && oid
                    .split(|&b| b == b'.')
                    .all(|s| !s.is_empty() && s.iter().all(u8::is_ascii_digit)))
            .then_some(())?;
            if !body.is_empty() {
                field(&mut body, 0x81)?;
            }
        }
        _ => return None,
    }
    if !message.is_empty() {
        let mut controls = field(&mut message, 0xa0)?;
        while !controls.is_empty() {
            let mut item = field(&mut controls, 0x30)?;
            field(&mut item, 4)?;
            if item.first() == Some(&1) {
                boolean(&mut item)?;
            }
            if !item.is_empty() {
                field(&mut item, 4)?;
            }
            item.is_empty().then_some(())?;
        }
    }
    (body.is_empty() && message.is_empty()).then_some(())
}

/// LDAP 布尔值须使用单字节 0x00 或 0xff。
fn boolean(body: &mut &[u8]) -> Option<()> {
    matches!(field(body, 1)?, [0 | 255]).then_some(())
}

/// 绑定只检查协议版本、名称及认证方法的编码，不读取密码内容。
fn bind(body: &mut &[u8]) -> Option<()> {
    matches!(field(body, 2)?, [2 | 3]).then_some(())?;
    field(body, 4)?;
    match take(body)? {
        (0x80, _) => Some(()),
        (0xa3, mut sasl) => {
            field(&mut sasl, 4)?;
            if !sasl.is_empty() {
                field(&mut sasl, 4)?;
            }
            sasl.is_empty().then_some(())
        }
        _ => None,
    }
}

/// 匿名客户端可直接搜索。检查范围、解引用策略、查询上限和过滤器标签。
fn search(body: &mut &[u8]) -> Option<()> {
    field(body, 4)?;
    matches!(field(body, 10)?, [0..=2]).then_some(())?;
    matches!(field(body, 10)?, [0..=3]).then_some(())?;
    integer(field(body, 2)?)?;
    integer(field(body, 2)?)?;
    boolean(body)?;
    let (filter, _) = take(body)?;
    matches!(filter, 0xa0..=0xa6 | 0x87 | 0xa8 | 0xa9).then_some(())?;
    let mut attrs = field(body, 0x30)?;
    while !attrs.is_empty() {
        field(&mut attrs, 4)?;
    }
    Some(())
}

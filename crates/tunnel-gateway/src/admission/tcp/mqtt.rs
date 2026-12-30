//! 识别 MQTT 3.1、3.1.1 和 5.0 的完整 CONNECT 报文，不复制或记录认证字段。
//!
//! 创建时间：2026-12-30T12:05:56+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, MAX_PREFIX};

/// 协议名称的两字节长度、名称和协议级别必须匹配同一版本。
const VERSIONS: [&[u8]; 3] = [
    b"\x00\x06MQIsdp\x03",
    b"\x00\x04MQTT\x04",
    b"\x00\x04MQTT\x05",
];

/// 校验定长前缀后才等待声明长度；粘连的后续报文不计入 CONNECT。
pub(super) fn classify(data: &[u8]) -> Decision {
    let Some(mut body) = data.strip_prefix(&[0x10]) else {
        return Decision::Reject;
    };
    let length = match variable_integer(&mut body) {
        Ok(value) => value,
        Err(decision) => return decision,
    };
    let fixed = data.len() - body.len();
    // 最短可变头和空客户端标识符共 12 字节。超限声明不等待后续分片。
    if length < 12 || fixed + length > MAX_PREFIX {
        return Decision::Reject;
    }
    if !VERSIONS
        .iter()
        .any(|version| body.starts_with(version) || version.starts_with(body))
    {
        return Decision::Reject;
    }
    let Some(packet) = body.get(..length) else {
        return Decision::NeedMore;
    };
    if connect(packet).is_some() {
        Decision::Accept
    } else {
        Decision::Reject
    }
}

/// 解码 MQTT 变长整数，区分拆包、超过四字节和非最短编码。
fn variable_integer(input: &mut &[u8]) -> Result<usize, Decision> {
    let mut value = 0;
    for index in 0..4 {
        let byte = *input.split_off_first().ok_or(Decision::NeedMore)?;
        value |= usize::from(byte & 0x7f) << (index * 7);
        if byte < 128 {
            if index > 0 && byte == 0 {
                return Err(Decision::Reject);
            }
            return Ok(value);
        }
    }
    Err(Decision::Reject)
}

/// 解析完整 CONNECT 可变头及载荷，标志位指定的每个字段必须恰好存在。
fn connect(mut body: &[u8]) -> Option<()> {
    let version = VERSIONS.iter().find(|v| body.starts_with(v))?;
    let level = *version.last()?;
    body = body.strip_prefix(*version)?;
    let flags = *body.split_off_first()?;
    body.split_off(..2)?;
    let will = flags & 0x04 != 0;
    let username = flags & 0x80 != 0;
    let password = flags & 0x40 != 0;
    // 保留位为零，无遗嘱时 QoS 和保留标志均为零；旧版密码须有用户名。
    if flags & 1 != 0
        || flags & 0x18 == 0x18
        || (!will && flags & 0x38 != 0)
        || (level < 5 && password && !username)
    {
        return None;
    }
    if level == 5 {
        properties(&mut body, false)?;
    }
    let client = string(&mut body)?;
    // 3.1 要求非空标识符，3.1.1 仅在清理会话时允许留空，5.0 可由服务端分配。
    if client.is_empty() && (level == 3 || (level == 4 && flags & 2 == 0)) {
        return None;
    }
    if will {
        let text = level == 5 && properties(&mut body, true)?;
        topic(&mut body)?;
        let payload = binary(&mut body)?;
        if text {
            std::str::from_utf8(payload).ok()?;
        }
    }
    if username {
        string(&mut body)?;
    }
    if password {
        binary(&mut body)?;
    }
    body.is_empty().then_some(())
}

/// 校验 MQTT 5.0 第 3.1 节定义的连接或遗嘱属性，返回遗嘱载荷是否声明为文本。
fn properties(body: &mut &[u8], will: bool) -> Option<bool> {
    let len = variable_integer(body).ok()?;
    let mut fields = body.split_off(..len)?;
    let mut seen = 0_u64;
    let mut text = false;
    while let Some(&id) = fields.split_off_first() {
        // 允许的属性标识符均为单字节，只有用户属性可以重复。
        let mask = 1_u64.checked_shl(id.into())?;
        if id != 0x26 && seen & mask != 0 {
            return None;
        }
        seen |= mask;
        match (will, id) {
            (_, 0x26) => {
                string(&mut fields)?;
                string(&mut fields)?;
            }
            (false, 0x11) | (true, 0x02 | 0x18) => {
                fields.split_off(..4)?;
            }
            (false, 0x21) => (fields.split_off(..2)? != [0, 0]).then_some(())?,
            (false, 0x22) => {
                fields.split_off(..2)?;
            }
            (false, 0x27) => (fields.split_off(..4)? != [0; 4]).then_some(())?,
            (false, 0x17 | 0x19) | (true, 0x01) => {
                let value = *fields.split_off_first()?;
                if value > 1 {
                    return None;
                }
                text = will && value == 1;
            }
            (false, 0x15) | (true, 0x03) => {
                string(&mut fields)?;
            }
            (false, 0x16) | (true, 0x09) => {
                binary(&mut fields)?;
            }
            (true, 0x08) => topic(&mut fields)?,
            _ => return None,
        }
    }
    // 认证数据必须同时指定认证方法。
    if seen & (1 << 0x16) != 0 && seen & (1 << 0x15) == 0 {
        return None;
    }
    Some(text)
}

/// 读取两字节网络序长度限定的二进制字段。
fn binary<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = u16::from_be_bytes(input.split_off(..2)?.try_into().ok()?);
    input.split_off(..usize::from(length))
}

/// MQTT 字符串必须为有效 UTF-8 且不得包含空字符。
fn string<'a>(input: &mut &'a [u8]) -> Option<&'a str> {
    let value = std::str::from_utf8(binary(input)?).ok()?;
    (!value.contains('\0')).then_some(value)
}

/// 遗嘱和响应主题必须是非空的具体主题名。
fn topic(input: &mut &[u8]) -> Option<()> {
    let value = string(input)?;
    (!value.is_empty() && !value.contains(['#', '+'])).then_some(())
}

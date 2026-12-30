//! 按 STUN 方法、消息长度和属性边界区分 Binding 与 TURN 业务请求。
//!
//! 创建时间：2026-12-30T13:01:53+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, LIMIT, complete, word};

/// RFC 8489 固定标识，位置在类型和消息长度之后。
const COOKIE: &[u8] = &[0x21, 0x12, 0xa4, 0x42];

/// 只识别请求或客户端指示，不使用应答或裸通道数据建立新会话。
fn method(name: &str, kind: u16) -> bool {
    match name {
        "stun" => matches!(kind, 0x0001 | 0x0011),
        "turn" => matches!(kind, 0x0003 | 0x0004 | 0x0008..=0x000b | 0x0016),
        _ => false,
    }
}

/// TCP 使用消息头内的长度确定首包结束位置，后续粘连数据由入口回放。
pub(super) fn stream(name: &str, data: &[u8]) -> Decision {
    if data.first().is_some_and(|&first| first != 0)
        || (data.len() >= 2 && !method(name, word(data)))
    {
        return Decision::Reject;
    }
    if data.len() < 4 {
        return Decision::NeedMore;
    }
    let size = usize::from(word(&data[2..])) + 20;
    if size > LIMIT || !size.is_multiple_of(4) || !COOKIE.starts_with(&data[4..data.len().min(8)]) {
        return Decision::Reject;
    }
    match data.get(..size) {
        Some(packet) => complete(message(name, packet)),
        None => Decision::NeedMore,
    }
}

/// 头部固定 20 字节，消息长度包含属性填充而不包含头部。
pub(super) fn message(name: &str, packet: &[u8]) -> bool {
    packet.len() >= 20
        && packet.len() == usize::from(word(&packet[2..])) + 20
        && &packet[4..8] == COOKIE
        && packet[8..20].iter().any(|&byte| byte != 0)
        && method(name, word(packet))
        && attributes(word(packet), &packet[20..]).is_some()
}

/// 校验各属性的填充、常用属性长度以及 TURN 对不同请求的必要字段。
fn attributes(method: u16, mut input: &[u8]) -> Option<()> {
    let mut transport = false;
    let mut peer = false;
    let mut channel = false;
    let mut connection = false;
    let mut payload = false;
    while !input.is_empty() {
        let head = input.split_off(..4)?;
        let kind = word(head);
        let len = usize::from(word(&head[2..]));
        let value = &input.split_off(..len.next_multiple_of(4))?[..len];
        match kind {
            0x0008 if len != 20 => return None,
            0x001c if !(16..=32).contains(&len) || !len.is_multiple_of(4) => return None,
            0x000d | 0x0024 if len != 4 => return None,
            0x0025 if len != 0 => return None,
            0x8029 | 0x802a if len != 8 => return None,
            0x8028 if len != 4 || !input.is_empty() => return None,
            0x0019 => {
                if transport || !matches!(value, [6 | 17, _, _, _]) {
                    return None;
                }
                transport = true;
            }
            0x0012 => {
                if !matches!((value.get(1), len), (Some(1), 8) | (Some(2), 20)) {
                    return None;
                }
                peer = true;
            }
            0x000c => {
                if channel || len != 4 || !(0x4000..=0x7fff).contains(&word(value)) {
                    return None;
                }
                channel = true;
            }
            0x002a if len == 4 => connection = true,
            0x002a => return None,
            0x0013 => payload = true,
            _ => {}
        }
    }
    let valid = match method {
        0x0003 => transport,
        0x0008 | 0x000a => peer,
        0x0009 => peer && channel,
        0x000b => connection,
        0x0016 => peer && payload,
        _ => true,
    };
    valid.then_some(())
}

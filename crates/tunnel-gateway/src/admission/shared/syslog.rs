//! 校验 Syslog 优先级、时间戳及 RFC 6587 的两种 TCP 定界方式。
//!
//! 创建时间：2026-12-30T13:03:09+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, LIMIT, complete};

/// 十进制长度前缀和按行分隔的消息不能混用，粘包时只校验首条。
pub(super) fn stream(data: &[u8], previous: usize) -> Decision {
    match data.first() {
        None => Decision::NeedMore,
        Some(b'1'..=b'9') => counted(data),
        Some(b'<') => {
            if data.len() >= 5 && priority(data).is_none() {
                return Decision::Reject;
            }
            let Some(offset) = data[previous..]
                .iter()
                .position(|b| matches!(*b, 0 | b'\n'))
            else {
                return Decision::NeedMore;
            };
            let row = &data[..previous + offset];
            complete(message(row.strip_suffix(b"\r").unwrap_or(row)))
        }
        _ => Decision::Reject,
    }
}

/// 最多扫描五位十进制长度，避免未定界文本被反复解析。
fn counted(data: &[u8]) -> Decision {
    let mut size = 0;
    for (index, &byte) in data.iter().take(6).enumerate() {
        if byte == b' ' {
            let start = index + 1;
            if size < 12 || start + size > LIMIT || data.get(start).is_some_and(|&b| b != b'<') {
                return Decision::Reject;
            }
            return match data.get(start..start + size) {
                Some(row) => complete(message(row)),
                None => Decision::NeedMore,
            };
        }
        if !byte.is_ascii_digit() || index == 5 {
            return Decision::Reject;
        }
        size = size * 10 + usize::from(byte - b'0');
    }
    Decision::NeedMore
}

/// 优先级必须是 0 至 191 的十进制数，不接受多余前导零。
fn priority(data: &[u8]) -> Option<&[u8]> {
    let value = data.strip_prefix(b"<")?;
    let end = value.iter().take(4).position(|&b| b == b'>')?;
    let number = &value[..end];
    if end == 0 || (end > 1 && number[0] == b'0') || !decimal(number, 0, 191) {
        return None;
    }
    Some(&value[end + 1..])
}

/// 校验单个 UDP 数据报或已完成定界的 TCP 消息。
pub(super) fn message(data: &[u8]) -> bool {
    let Some(body) = priority(data) else {
        return false;
    };
    if let Some(rest) = body.strip_prefix(b"1 ") {
        modern(rest).is_some()
    } else {
        legacy(body)
    }
}

/// RFC 5424 允许以短横线表示缺失值，头部字段必须为可打印 ASCII。
fn modern(data: &[u8]) -> Option<()> {
    let mut parts = data.splitn(6, |&b| b == b' ');
    let time = parts.next()?;
    if time != b"-" && !timestamp(time) {
        return None;
    }
    for limit in [255, 48, 128, 32] {
        let value = parts.next()?;
        if value.is_empty() || value.len() > limit || !value.iter().all(u8::is_ascii_graphic) {
            return None;
        }
    }
    let rest = parts.next()?;
    if rest == b"-" || rest.starts_with(b"- ") {
        return Some(());
    }
    let fields = rest.strip_prefix(b"[")?;
    let end = fields.iter().position(|&b| b == b']')?;
    (end > 0 && fields[0].is_ascii_graphic()).then_some(())
}

/// RFC 3164 使用英文缩写月份，单数字日期的十位为空格。
fn legacy(data: &[u8]) -> bool {
    if data.len() <= 16 || data[3] != b' ' || data[6] != b' ' || data[15] != b' ' {
        return false;
    }
    let day = &data[4..6];
    matches!(
        &data[..3],
        b"Jan"
            | b"Feb"
            | b"Mar"
            | b"Apr"
            | b"May"
            | b"Jun"
            | b"Jul"
            | b"Aug"
            | b"Sep"
            | b"Oct"
            | b"Nov"
            | b"Dec"
    ) && decimal(day.strip_prefix(b" ").unwrap_or(day), 1, 31)
        && clock(&data[7..15])
        && data[16].is_ascii_graphic()
}

/// 验证带时区的时间戳，可携带一至六位小数秒。
fn timestamp(data: &[u8]) -> bool {
    if data.len() < 20
        || data[4] != b'-'
        || data[7] != b'-'
        || data[10] != b'T'
        || !decimal(&data[..4], 0, 9999)
        || !decimal(&data[5..7], 1, 12)
        || !decimal(&data[8..10], 1, 31)
        || !clock(&data[11..19])
    {
        return false;
    }
    let mut zone = &data[19..];
    if let Some(fraction) = zone.strip_prefix(b".") {
        let count = fraction.iter().take_while(|b| b.is_ascii_digit()).count();
        if !(1..=6).contains(&count) {
            return false;
        }
        zone = &fraction[count..];
    }
    zone == b"Z"
        || (zone.len() == 6
            && matches!(zone[0], b'+' | b'-')
            && zone[3] == b':'
            && decimal(&zone[1..3], 0, 23)
            && decimal(&zone[4..], 0, 59))
}

/// 调用方已截取固定八字节的时分秒。
fn clock(data: &[u8]) -> bool {
    data[2] == b':'
        && data[5] == b':'
        && decimal(&data[..2], 0, 23)
        && decimal(&data[3..5], 0, 59)
        && decimal(&data[6..], 0, 59)
}

/// 解析限定长度的无符号十进制字段。
fn decimal(data: &[u8], min: u16, max: u16) -> bool {
    data.iter().all(u8::is_ascii_digit)
        && std::str::from_utf8(data)
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
            .is_some_and(|n| (min..=max).contains(&n))
}

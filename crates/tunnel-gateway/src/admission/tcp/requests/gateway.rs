//! 对 AJP 和 FastCGI 的首个前端请求校验方向、记录长度及内部字段边界。
//!
//! 创建时间：2026-12-30T13:09:46+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, MAX_PREFIX, complete};

/// 识别 FastCGI v1 的 BEGIN_REQUEST，含尾部填充在内的整条记录到齐后放行。
pub(super) fn fastcgi(data: &[u8]) -> Decision {
    if ![1, 1].starts_with(data) && !data.starts_with(&[1, 1]) {
        return Decision::Reject;
    }
    let [1, 1, high, low, size_hi, size_lo, padding, reserved, ..] = data else {
        return Decision::NeedMore;
    };
    if (*high == 0 && *low == 0) || (*size_hi, *size_lo, *reserved) != (0, 8, 0) {
        return Decision::Reject;
    }
    if data.len() < 16 + usize::from(*padding) {
        return Decision::NeedMore;
    }
    // 仅有三种标准角色，标志仅定义保持连接位，其余五字节保留为零。
    complete(matches!(&data[8..16], [0, 1..=3, 0 | 1, 0, 0, 0, 0, 0]))
}

/// AJP 1.3 前端发起的记录以 0x1234 开头，包长不含前四字节。
pub(super) fn ajp(data: &[u8]) -> Decision {
    if ![0x12, 0x34].starts_with(data) && !data.starts_with(&[0x12, 0x34]) {
        return Decision::Reject;
    }
    let [_, _, hi, lo, ..] = data else {
        return Decision::NeedMore;
    };
    let end = 4 + usize::from(u16::from_be_bytes([*hi, *lo]));
    if !(5..=MAX_PREFIX).contains(&end) {
        return Decision::Reject;
    }
    match data.get(4..end) {
        None => Decision::NeedMore,
        Some([10]) => Decision::Accept,
        Some([2, rest @ ..]) => complete(forward(rest).is_some()),
        _ => Decision::Reject,
    }
}

/// 跳过转发请求的固定字段后，逐项消费头和属性，禁止未解释的尾部字节。
fn forward(mut data: &[u8]) -> Option<()> {
    let method = *data.split_off_first()?;
    if !matches!(method, 1..=27 | 255)
        || !matches!(text(&mut data)?, b"HTTP/1.0" | b"HTTP/1.1" | b"HTTP/2.0")
        || text(&mut data)?.is_empty()
        || text(&mut data)?.is_empty()
    {
        return None;
    }
    // 远程主机名允许用 0xffff 表示未解析。
    if data.starts_with(&[255, 255]) {
        data.split_off(..2)?;
    } else {
        text(&mut data)?;
    }
    if text(&mut data)?.is_empty() || word(&mut data)? == 0 || *data.split_off_first()? > 1 {
        return None;
    }
    for _ in 0..word(&mut data)? {
        if data.first() == Some(&0xa0) {
            if !(0xa001..=0xa00e).contains(&word(&mut data)?) {
                return None;
            }
        } else if text(&mut data)?.is_empty() {
            return None;
        }
        text(&mut data)?;
    }
    let mut stored = false;
    loop {
        match *data.split_off_first()? {
            1..=9 | 12 => {
                text(&mut data)?;
            }
            10 => {
                text(&mut data)?;
                text(&mut data)?;
            }
            11 => {
                word(&mut data)?;
            }
            13 if !stored && method == 255 => stored = !text(&mut data)?.is_empty(),
            255 => return (data.is_empty() && stored == (method == 255)).then_some(()),
            _ => return None,
        }
    }
}

/// 读取 AJP 大端无符号短整数。
fn word(input: &mut &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(input.split_off(..2)?.try_into().ok()?))
}

/// AJP 字符串长不含末尾的零字节。
fn text<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = usize::from(word(input)?);
    let value = input.split_off(..length)?;
    (*input.split_off_first()? == 0 && !value.contains(&0)).then_some(value)
}

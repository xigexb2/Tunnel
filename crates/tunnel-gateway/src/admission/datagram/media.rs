//! 按实时媒体包头、扩展、填充和控制消息长度识别 RTP 与 RTCP
//!
//! 创建时间：2026-12-30T13:02:00+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::word;

/// RTP 没有固定魔数，仅按常用静态与动态载荷类型及包结构识别
pub(super) fn rtp(mut input: &[u8]) -> Option<()> {
    let header = input.split_off(..12)?;
    if header[0] >> 6 != 2
        || !matches!(header[1] & 127, 0 | 3..=18 | 25 | 26 | 28 | 31..=34 | 96..=127)
    {
        return None;
    }
    let sources = usize::from(header[0] & 15);
    input.split_off(..4 * sources)?;
    if header[0] & 0x10 != 0 {
        word(&mut input)?;
        let words = word(&mut input)?;
        input.split_off(..4 * words)?;
    }
    (!unpad(header[0], input)?.is_empty()).then_some(())
}

/// RTCP 允许复合控制报文，长度以四字节为单位且仅末包允许填充
pub(super) fn rtcp(mut input: &[u8]) -> Option<()> {
    if input.is_empty() {
        return None;
    }
    while !input.is_empty() {
        let first = *input.split_off_first()?;
        let kind = *input.split_off_first()?;
        let length = word(&mut input)?;
        let body = input.split_off(..4 * length)?;
        if first >> 6 != 2 || (first & 0x20 != 0 && !input.is_empty()) {
            return None;
        }
        let size = unpad(first, body)?.len();
        let count = usize::from(first & 31);
        match kind {
            200 if size >= 24 + 24 * count => {}
            201 if size >= 4 + 24 * count => {}
            202 if count > 0 && size >= 8 * count => {}
            203 if count > 0 && size >= 4 * count => {}
            204..=206 if size >= 8 => {}
            207 if count == 0 && size >= 4 => {}
            _ => return None,
        }
    }
    Some(())
}

/// 填充长度自身占一字节，不允许零值或覆盖包头
fn unpad(first: u8, data: &[u8]) -> Option<&[u8]> {
    if first & 0x20 == 0 {
        return Some(data);
    }
    let size = usize::from(*data.last()?);
    if size == 0 {
        return None;
    }
    data.get(..data.len().checked_sub(size)?)
}

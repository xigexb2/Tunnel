//! 识别安全协议的首轮握手结构，身份认证由目标端执行
//!
//! 创建时间：2026-12-30T13:01:31+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{short, vector, word};

/// WireGuard 的握手发起报文类型为小端一，固定长度且临时公钥及首个标签不能为空
pub(super) fn wireguard(data: &[u8]) -> Option<()> {
    (data.len() == 148
        && data.starts_with(&[1, 0, 0, 0])
        && data[8..40].iter().any(|&b| b != 0)
        && data[116..132].iter().any(|&b| b != 0))
    .then_some(())
}

/// DTLS 首条记录必须是初始纪元的 ClientHello，分片从握手起点开始
pub(super) fn dtls(mut input: &[u8]) -> Option<()> {
    let record = input.split_off(..11)?;
    if !matches!(record, [22, 254, 255 | 253, 0, 0, ..]) {
        return None;
    }
    let mut handshake = vector(&mut input)?;
    if *handshake.split_off_first()? != 1 {
        return None;
    }
    let size = uint24(&mut handshake)?;
    if handshake.split_off(..5)? != [0; 5]
        || uint24(&mut handshake)? != handshake.len()
        || size < handshake.len()
        || !(42..=131_700).contains(&size)
    {
        return None;
    }
    // 允许分片的首段，后续握手正文仍由目标端按 DTLS 序号和偏移重组
    let fragmented = size > handshake.len();
    if !matches!(handshake.split_off(..34)?, [254, 253 | 255, ..]) {
        return None;
    }
    if fragmented {
        return Some(());
    }
    if short(&mut handshake)?.len() > 32 {
        return None;
    }
    short(&mut handshake)?;
    let suites = vector(&mut handshake)?;
    if suites.is_empty() || !suites.len().is_multiple_of(2) || !short(&mut handshake)?.contains(&0)
    {
        return None;
    }
    if !handshake.is_empty() {
        vector(&mut handshake)?;
    }
    handshake.is_empty().then_some(())
}

/// 读取 DTLS 的三字节握手长度
fn uint24(input: &mut &[u8]) -> Option<usize> {
    Some((usize::from(*input.split_off_first()?) << 16) | word(input)?)
}

/// 兼容带非 ESP 标记的封装，要求 IKE_SA_INIT 包含提议、密钥交换和随机数
pub(super) fn ikev2(data: &[u8]) -> Option<()> {
    let mut input = data.strip_prefix(&[0; 4]).unwrap_or(data);
    let length = input.len();
    let header = input.split_off(..28)?;
    if header[..8] == [0; 8]
        || header[8..16] != [0; 8]
        || header[17..20] != [0x20, 34, 8]
        || header[20..24] != [0; 4]
        || u32::from_be_bytes(header[24..28].try_into().ok()?) as usize != length
    {
        return None;
    }
    let mut kind = header[16];
    let mut stages = 0;
    while kind != 0 {
        let next = *input.split_off_first()?;
        input.split_off_first()?;
        let length = word(&mut input)?.checked_sub(4)?;
        let body = input.split_off(..length)?;
        match kind {
            33 if body.len() >= 16 && body[5] == 1 => stages |= 1,
            34 if body.len() > 4 && body[2..4] == [0; 2] => stages |= 2,
            40 if (16..=256).contains(&length) => stages |= 4,
            41 | 43 if length >= 4 => {}
            _ => return None,
        }
        kind = next;
    }
    (stages == 7 && input.is_empty()).then_some(())
}

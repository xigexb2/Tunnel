//! 校验灯光控制数据、AppleMIDI 邀请及 UDT 系列首次握手。
//!
//! 创建时间：2026-12-30T13:09:14+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::word;

/// Art-Net 的操作码是小端序，协议版本和 DMX 数据长度则为大端序。
pub(super) fn artnet(data: &[u8]) -> bool {
    if data.len() < 12 || !data.starts_with(b"Art-Net\0") || word(&data[10..]) != 14 {
        return false;
    }
    match u16::from_le_bytes([data[8], data[9]]) {
        0x2000 => matches!(data.len(), 14 | 18 | 22) && data[12] & 0xc0 == 0,
        0x5000 if data.len() >= 18 => {
            let count = word(&data[16..]);
            data[15] < 128
                && (2..=512).contains(&count)
                && count.is_multiple_of(2)
                && data.len() == 18 + count
        }
        0x5200 => data[12..] == [0, 0],
        _ => false,
    }
}

/// E1.31 数据包各层的标记和长度字段覆盖当前层到包末尾的完整区域。
pub(super) fn sacn(data: &[u8]) -> bool {
    if !(126..=638).contains(&data.len())
        || !data.starts_with(b"\x00\x10\x00\x00ASC-E1.17\x00\x00\x00")
    {
        return false;
    }
    let layer = |pos: usize| word(&data[pos..]) == (0x7000 | (data.len() - pos));
    layer(16)
        && data[18..22] == [0, 0, 0, 4]
        && data[22..38] != [0; 16]
        && layer(38)
        && data[40..44] == [0, 0, 0, 2]
        && data[44..108].contains(&0)
        && data[108] <= 200
        && word(&data[109..]) <= 63999
        && data[112] & 0x1f == 0
        && (1..=63999).contains(&word(&data[113..]))
        && layer(115)
        && data[117..123] == [2, 0xa1, 0, 0, 0, 1]
        && word(&data[123..]) == data.len() - 125
}

/// SRT 的首次握手沿用 UDT 第四版数据报模式，两者在此阶段的线格式可能相同。
pub(super) fn handshake(name: &str, data: &[u8]) -> bool {
    if data.len() != 64 || !data.starts_with(&[0x80, 0, 0, 0, 0, 0, 0, 0]) {
        return false;
    }
    let field = |i: usize| u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
    field(12) == 0
        && field(16) == 4
        && (field(20) == 2 || (name == "udt" && field(20) == 1))
        && field(24) <= 0x7fff_ffff
        && (76..=65535).contains(&field(28))
        && field(32) >= 2
        && field(36) == 1
        && field(40) != 0
        && field(44) == 0
}

/// RTP-MIDI 常用 AppleMIDI 会话先发 IN 邀请，尾部可携带以零结尾的会话名称。
pub(super) fn midi(data: &[u8]) -> bool {
    if data.len() < 16 || !data.starts_with(b"\xff\xffIN\0\0\0\x02") {
        return false;
    }
    let tail = &data[16..];
    tail.is_empty()
        || tail.strip_suffix(&[0]).is_some_and(|name| {
            std::str::from_utf8(name).is_ok_and(|s| !s.chars().any(char::is_control))
        })
}

//! 区分共享 TPKT 和 X.224 连接头的远程桌面与 S7，并校验直接承载的 SMB 协商请求。
//!
//! 创建时间：2026-12-30T13:01:11+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, be, le, verdict};

/// TPKT 第 3 版的连接请求只有一段 X.224 头，长度字节覆盖自身之后的所有字段。
pub(super) fn connection(data: &[u8], rdp: bool) -> Decision {
    if data.get(1).is_some_and(|&b| b != 0) {
        return Decision::Reject;
    }
    if data.len() < 4 {
        return Decision::NeedMore;
    }
    let size = be(&data[2..]);
    if !(11..=260).contains(&size)
        || data.get(4).is_some_and(|&n| usize::from(n) + 5 != size)
        || data.get(5).is_some_and(|&kind| kind != 0xe0)
    {
        return Decision::Reject;
    }
    let Some(packet) = data.get(..size) else {
        return Decision::NeedMore;
    };
    if packet[6..8] != [0; 2] || packet[10] != 0 {
        return Decision::Reject;
    }
    let extra = &packet[11..];
    verdict(if rdp { desktop(extra) } else { s7(extra) })
}

/// 仅允许可选的远程桌面 Cookie、协议协商和关联标识，禁止将 S7 参数视为路由令牌。
fn desktop(mut fields: &[u8]) -> bool {
    if fields.starts_with(b"Cookie: ") {
        let Some(end) = fields.windows(2).position(|s| s == b"\r\n") else {
            return false;
        };
        if end <= 8
            || !fields[..end]
                .iter()
                .all(|b| b.is_ascii_graphic() || *b == b' ')
        {
            return false;
        }
        fields = &fields[end + 2..];
    }
    if fields.is_empty() {
        return true;
    }
    let Some(request) = fields.split_off(..8) else {
        return false;
    };
    if request[0] != 1
        || request[1] & !0x0b != 0
        || le(&request[2..]) != 8
        || request[4] & !0x1f != 0
        || request[5..] != [0; 3]
    {
        return false;
    }
    if request[1] & 8 == 0 {
        fields.is_empty()
    } else {
        fields.len() == 36 && fields.starts_with(&[6, 0, 36, 0]) && fields[20..] == [0; 16]
    }
}

/// S7 的 ISO 连接请求必须给出调用方和被调用方 TSAP，传输单元大小参数可选。
fn s7(mut fields: &[u8]) -> bool {
    let mut seen = 0;
    while let [kind, len, rest @ ..] = fields {
        fields = rest;
        let Some(value) = fields.split_off(..usize::from(*len)) else {
            return false;
        };
        let bit = match kind {
            0xc0 if matches!(value, [7..=13]) => 1,
            0xc1 if (1..=32).contains(len) => 2,
            0xc2 if (1..=32).contains(len) => 4,
            _ => return false,
        };
        if seen & bit != 0 {
            return false;
        }
        seen |= bit;
    }
    fields.is_empty() && seen & 6 == 6
}

/// 校验直接 TCP 承载的三字节大端长度，拒绝超出全局前缀上限的帧。
pub(super) fn smb(data: &[u8]) -> Decision {
    if data.get(1).is_some_and(|&b| b != 0) {
        return Decision::Reject;
    }
    if data.len() < 4 {
        return Decision::NeedMore;
    }
    let size = be(&data[2..]);
    if !(38..=super::super::MAX_PREFIX - 4).contains(&size)
        || data.get(4).is_some_and(|&b| !matches!(b, 0xfe | 0xff))
    {
        return Decision::Reject;
    }
    let Some(packet) = data.get(4..4 + size) else {
        return Decision::NeedMore;
    };
    verdict(match &packet[..4] {
        b"\xffSMB" => smb1(packet),
        b"\xfeSMB" => smb2(packet),
        _ => false,
    })
}

/// SMB1 协商请求中的每条方言均由格式字节、非空名称与零终止符组成。
fn smb1(packet: &[u8]) -> bool {
    if packet[4] != 0x72
        || packet[9] & 0x80 != 0
        || packet[32] != 0
        || le(&packet[33..]) != packet.len() - 35
    {
        return false;
    }
    let Some(dialects) = packet[35..].strip_suffix(&[0]) else {
        return false;
    };
    dialects.split(|b| *b == 0).all(|d| {
        d.len() > 1 && d[0] == 2 && d[1..].iter().all(|b| b.is_ascii_graphic() || *b == b' ')
    })
}

/// SMB2/3 协商在固定 64 字节头之后声明方言列表，后续可携带 3.1.1 上下文。
fn smb2(packet: &[u8]) -> bool {
    if packet.len() < 102
        || le(&packet[4..]) != 64
        || le(&packet[12..]) != 0
        || packet[16] & 1 != 0
        || le(&packet[64..]) != 36
    {
        return false;
    }
    let count = le(&packet[66..]);
    let Some(dialects) = packet.get(100..100 + 2 * count) else {
        return false;
    };
    dialects
        .as_chunks::<2>()
        .0
        .iter()
        .any(|d| matches!(le(d), 0x0202 | 0x0210 | 0x02ff | 0x0300 | 0x0302 | 0x0311))
}

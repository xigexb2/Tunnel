//! 识别 EtherNet/IP、FINS/TCP 与三菱 MC 协议常用请求，限制地址和数据字段长度。
//!
//! 创建时间：2026-12-30T13:10:56+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, MAX_PREFIX, be32, hex, le16, prefix, verdict};

/// EtherNet/IP 未注册会话仅接受注册和枚举，发送方上下文由调用方定义。
pub(super) fn ethernet_ip(data: &[u8]) -> Decision {
    let register = data[0] == 0x65;
    if !matches!(data[0], 4 | 0x63..=0x65) || data.get(1).is_some_and(|b| *b != 0) {
        return Decision::Reject;
    }
    if data.len() < 4 {
        return Decision::NeedMore;
    }
    let size = le16(&data[2..]);
    if size != if register { 4 } else { 0 } {
        return Decision::Reject;
    }
    let Some(frame) = data.get(..24 + size) else {
        return Decision::NeedMore;
    };
    verdict(
        frame[4..12] == [0; 8]
            && frame[20..24] == [0; 4]
            && (!register || frame[24..] == [1, 0, 0, 0]),
    )
}

/// FINS/TCP 客户端首先请求节点地址，节点 0 表示由服务器分配。
pub(super) fn fins(data: &[u8]) -> Decision {
    if !prefix(data, b"FINS\0\0\0\x0c\0\0\0\0\0\0\0\0") {
        return Decision::Reject;
    }
    if data.len() < 20 {
        return Decision::NeedMore;
    }
    verdict(be32(&data[16..]) <= 254)
}

/// MC 3E 与 4E 存在二进制和 ASCII 两种编码，4E 额外携带序列号与保留字段。
pub(super) fn mc(data: &[u8]) -> Decision {
    match data[0] {
        0x50 | 0x54 => binary(data),
        b'5' => ascii(data),
        _ => Decision::Reject,
    }
}

/// 二进制帧的请求长度从监视定时器开始计算，所有多字节整数均为小端。
fn binary(data: &[u8]) -> Decision {
    let head = if data[0] == 0x54 { 13 } else { 9 };
    if data.get(1).is_some_and(|b| *b != 0) {
        return Decision::Reject;
    }
    if data.len() < head {
        return Decision::NeedMore;
    }
    let size = le16(&data[head - 2..]);
    if !(6..=MAX_PREFIX - head).contains(&size) || (head == 13 && data[4..6] != [0; 2]) {
        return Decision::Reject;
    }
    let Some(request) = data.get(head..head + size) else {
        return Decision::NeedMore;
    };
    verdict(command(
        le16(&request[2..]),
        le16(&request[4..]),
        &request[6..],
        false,
    ))
}

/// ASCII 帧的长度按字符数计算，固定字段必须是十六进制字符。
fn ascii(data: &[u8]) -> Decision {
    if !prefix(data, b"5000") && !prefix(data, b"5400") {
        return Decision::Reject;
    }
    let head = if data.starts_with(b"5400") { 26 } else { 18 };
    if data.len() < head {
        return Decision::NeedMore;
    }
    if !data[..head].iter().all(u8::is_ascii_hexdigit) || (head == 26 && &data[8..12] != b"0000") {
        return Decision::Reject;
    }
    let Some(size) = hex(&data[head - 4..head]) else {
        return Decision::Reject;
    };
    if !(12..=MAX_PREFIX - head).contains(&size) {
        return Decision::Reject;
    }
    let Some(request) = data.get(head..head + size) else {
        return Decision::NeedMore;
    };
    let (Some(op), Some(sub)) = (hex(&request[4..8]), hex(&request[8..12])) else {
        return Decision::Reject;
    };
    verdict(
        request[..4].iter().all(u8::is_ascii_hexdigit) && command(op, sub, &request[12..], true),
    )
}

/// 校验设备批量读写、CPU 型号查询和回环测试命令的字段与点数。
fn command(op: usize, sub: usize, body: &[u8], ascii: bool) -> bool {
    let width = if ascii { 2 } else { 1 };
    match (op, sub) {
        (0x0101, 0) => body.is_empty(),
        (0x0619, 0) => number(body, ascii).is_some_and(|n| n > 0 && body.len() == 2 * width + n),
        (0x0401 | 0x1401, 0..=3) => {
            let address = if sub & 2 != 0 { 6 } else { 4 } * width;
            if body.len() < address + 2 * width {
                return false;
            }
            if ascii {
                let name = if sub & 2 != 0 { 4 } else { 2 };
                if !body[0].is_ascii_uppercase()
                    || !body[..name]
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || *b == b'*')
                    || !body[name..address].iter().all(u8::is_ascii_hexdigit)
                {
                    return false;
                }
            } else if body[address - width] == 0 && sub & 2 == 0 {
                return false;
            }
            let Some(points) = number(&body[address..], ascii) else {
                return false;
            };
            let value_len = if op == 0x0401 {
                0
            } else if sub & 1 == 0 {
                2 * width * points
            } else if ascii {
                points
            } else {
                points.div_ceil(2)
            };
            points > 0
                && body.len() == address + 2 * width + value_len
                && (!ascii
                    || body[address + 2 * width..]
                        .iter()
                        .all(u8::is_ascii_hexdigit))
        }
        _ => false,
    }
}

/// 按帧编码读取一个 16 位长度或点数。
fn number(bytes: &[u8], ascii: bool) -> Option<usize> {
    if ascii {
        hex(bytes.get(..4)?)
    } else {
        Some(le16(bytes.get(..2)?))
    }
}

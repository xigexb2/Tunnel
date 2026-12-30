//! 校验工业明文协议的长度、功能字段和链路校验值，不解析后续现场业务。
//!
//! 创建时间：2026-12-30T13:02:02+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, be, le, verdict};

/// Modbus TCP 的协议标识必须为零，MBAP 长度覆盖单元标识以及整个请求 PDU。
pub(super) fn modbus(data: &[u8]) -> Decision {
    if data.iter().skip(2).take(2).any(|b| *b != 0) {
        return Decision::Reject;
    }
    if data.len() < 6 {
        return Decision::NeedMore;
    }
    let len = be(&data[4..]);
    if !(2..=254).contains(&len) {
        return Decision::Reject;
    }
    let Some(pdu) = data.get(7..6 + len) else {
        return Decision::NeedMore;
    };
    verdict(match pdu[0] {
        1 | 2 => pdu.len() == 5 && address_range(&pdu[1..], 2000),
        3 | 4 => pdu.len() == 5 && address_range(&pdu[1..], 125),
        5 => pdu.len() == 5 && matches!(be(&pdu[3..]), 0 | 0xff00),
        6 => pdu.len() == 5,
        7 | 11 | 12 | 17 => pdu.len() == 1,
        8 => pdu.len() >= 5 && pdu.len() % 2 == 1 && be(&pdu[1..]) <= 0x15,
        15 => {
            pdu.len() >= 7
                && address_range(&pdu[1..], 1968)
                && counted(&pdu[5..], be(&pdu[3..]).div_ceil(8))
        }
        16 => {
            pdu.len() >= 8 && address_range(&pdu[1..], 123) && counted(&pdu[5..], 2 * be(&pdu[3..]))
        }
        20 | 21 => file_records(&pdu[1..], pdu[0] == 21),
        22 => pdu.len() == 7,
        23 => {
            pdu.len() >= 12
                && address_range(&pdu[1..], 125)
                && address_range(&pdu[5..], 121)
                && counted(&pdu[9..], 2 * be(&pdu[7..]))
        }
        24 => pdu.len() == 3,
        43 => matches!(pdu, [43, 14, 1..=4, _]),
        _ => false,
    })
}

/// 校验连续地址区间和功能码规定的读写数量上限。
fn address_range(fields: &[u8], limit: usize) -> bool {
    let amount = be(&fields[2..]);
    (1..=limit).contains(&amount) && be(fields) + amount <= 65536
}

/// 数量推导的字节数必须与声明值及实际剩余字节数一致。
fn counted(bytes: &[u8], expected: usize) -> bool {
    bytes.len() == expected + 1 && usize::from(bytes[0]) == expected
}

/// 读写文件记录的各个子请求均带固定头，写请求另带指定数量的寄存器数据。
fn file_records(bytes: &[u8], write: bool) -> bool {
    if bytes.len() < 8 || !counted(bytes, bytes.len() - 1) {
        return false;
    }
    let mut records = &bytes[1..];
    while !records.is_empty() {
        let Some(header) = records.split_off(..7) else {
            return false;
        };
        let words = be(&header[5..]);
        if header[0] != 6
            || be(&header[1..]) == 0
            || !(1..=125).contains(&words)
            || (write && records.split_off(..2 * words).is_none())
        {
            return false;
        }
    }
    true
}

/// IEC 60870-5-104 的 U、S 帧只带控制域，I 帧另含 ASDU 头和信息体地址。
pub(super) fn iec104(data: &[u8]) -> Decision {
    let Some(&length) = data.get(1) else {
        return Decision::NeedMore;
    };
    if !matches!(length, 4 | 13..=253) {
        return Decision::Reject;
    }
    let Some(body) = data.get(2..2 + usize::from(length)) else {
        return Decision::NeedMore;
    };
    verdict(match body[0] & 3 {
        3 => matches!(body, [7 | 11 | 19 | 35 | 67 | 131, 0, 0, 0]),
        1 => body.len() == 4 && body[0] == 1 && body[1] == 0 && body[2] & 1 == 0,
        _ => {
            body.len() >= 13
                && body[2] & 1 == 0
                && body[4] != 0
                && body[5] & 0x7f != 0
                && body[6] & 0x3f != 0
        }
    })
}

/// OPC UA TCP 握手只允许 HEL 或反向连接 RHE，字符串均为小端长度前缀。
pub(super) fn opcua(data: &[u8]) -> Decision {
    let reverse = data[0] == b'R';
    let marker = if reverse { b"RHEF" } else { b"HELF" };
    if !marker.starts_with(&data[..data.len().min(4)]) {
        return Decision::Reject;
    }
    if data.len() < 8 {
        return Decision::NeedMore;
    }
    let size = little(&data[4..]);
    if !(16..=8208).contains(&size) || (!reverse && size < 32) {
        return Decision::Reject;
    }
    let Some(mut fields) = data.get(8..size) else {
        return Decision::NeedMore;
    };
    if reverse {
        if ua_string(&mut fields).is_none_or(str::is_empty) {
            return Decision::Reject;
        }
    } else {
        let hello = &fields[..20];
        if little(hello) != 0 || little(&hello[4..]) < 8192 || little(&hello[8..]) < 8192 {
            return Decision::Reject;
        }
        fields = &fields[20..];
    }
    verdict(ua_string(&mut fields).is_some_and(|url| {
        url.strip_prefix("opc.tcp://")
            .is_some_and(|tail| !tail.is_empty())
            && !url.contains(['\0', ' '])
            && fields.is_empty()
    }))
}

/// 读取已通过长度检查的 OPC UA 无符号 32 位字段。
fn little(bytes: &[u8]) -> usize {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize
}

/// 握手中的地址最长 4096 字节，拒绝空指针编码及无效 UTF-8。
fn ua_string<'a>(fields: &mut &'a [u8]) -> Option<&'a str> {
    let size = little(fields.split_off(..4)?);
    (size <= 4096).then_some(())?;
    std::str::from_utf8(fields.split_off(..size)?).ok()
}

/// DNP3 长度不包含同步字节、长度本身及校验码，每 16 字节数据各有独立校验码。
pub(super) fn dnp3(data: &[u8]) -> Decision {
    if data.get(1).is_some_and(|&b| b != 0x64) || data.get(2).is_some_and(|&b| b < 5) {
        return Decision::Reject;
    }
    if data.len() < 10 {
        return Decision::NeedMore;
    }
    let count = usize::from(data[2]) - 5;
    let control = data[3];
    let valid = match control & 0x4f {
        0x40 | 0x49 => control & 0x30 == 0 && count == 0,
        0x42 => control & 0x10 != 0 && count == 0,
        0x43 => control & 0x10 != 0 && count > 0,
        0x44 => control & 0x30 == 0 && count > 0,
        0 | 1 | 11 | 15 => control & 0x20 == 0 && count == 0,
        _ => false,
    };
    if !valid || !valid_block(&data[..10]) {
        return Decision::Reject;
    }
    let total = 10 + count + count.div_ceil(16) * 2;
    let Some(body) = data.get(10..total) else {
        return Decision::NeedMore;
    };
    verdict(body.chunks(18).all(valid_block))
}

/// 按 CRC-16/DNP 的反射多项式计算链路差错校验，与块尾小端字段比较。
fn valid_block(block: &[u8]) -> bool {
    let (payload, check) = block.split_at(block.len() - 2);
    let mut crc = 0_u16;
    for byte in payload {
        crc ^= u16::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0xa6bc } else { 0 };
        }
    }
    usize::from(!crc) == le(check)
}

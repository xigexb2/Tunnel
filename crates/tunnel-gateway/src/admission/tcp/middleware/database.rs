//! 检查 ClickHouse 原生问候、Oracle Net 连接描述符、Bolt 版本提议和 DRDA 属性交换。
//!
//! 创建时间：2026-12-30T13:09:04+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{
    Decision, MAX_PREFIX, Parse, be16, byte, check, compact, complete, label, magic, take, varint,
};

/// 按变长字符串边界跳过密码，全部字段到齐后再检查可见字段，避免分片时重复扫描。
pub(super) fn clickhouse(mut data: &[u8]) -> Parse {
    magic(&mut data, &[0])?;
    let client = compact(&mut data)?;
    check((1..=1024).contains(&client.len()))?;
    check((1..=9999).contains(&varint(&mut data)?))?;
    check(varint(&mut data)? <= 9999)?;
    check((10000..=999999).contains(&varint(&mut data)?))?;
    let database = compact(&mut data)?;
    let user = compact(&mut data)?;
    compact(&mut data)?;
    check(label(client) && (database.is_empty() || label(database)) && label(user))
}

/// Oracle 首次 CONNECT 使用标准包头，较长的连接描述符可单独装入后续 DATA 包。
pub(super) fn oracle(mut data: &[u8]) -> Parse {
    let length = be16(&mut data)?;
    check(length >= 34)?;
    take(&mut data, 2)?;
    check(byte(&mut data)? == 1)?;
    take(&mut data, 3)?;
    let version = be16(&mut data)?;
    let compatible = be16(&mut data)?;
    check((0x100..=0x1ff).contains(&version) && (0x100..=version).contains(&compatible))?;
    take(&mut data, 12)?;
    let size = be16(&mut data)?;
    let offset = be16(&mut data)?;
    check((34..=length).contains(&offset) && size > 0 && offset + size <= MAX_PREFIX)?;
    take(&mut data, offset - 28)?;
    if length == offset {
        check(length + 10 + size <= MAX_PREFIX && be16(&mut data)? == 10 + size)?;
        take(&mut data, 2)?;
        check(byte(&mut data)? == 6)?;
        take(&mut data, 5)?;
    } else {
        check(length == offset + size)?;
    }
    let descriptor = std::str::from_utf8(take(&mut data, size)?).map_err(|_| Decision::Reject)?;
    let text = descriptor.trim();
    let root = text
        .strip_prefix('(')
        .and_then(|s| s.split_once('='))
        .ok_or(Decision::Reject)?
        .0
        .trim();
    check(
        root.eq_ignore_ascii_case("DESCRIPTION") || root.eq_ignore_ascii_case("DESCRIPTION_LIST"),
    )?;
    check(
        text.ends_with(')')
            && !text.contains('\0')
            && text.split('(').any(|s| {
                s.split_once('=')
                    .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("CONNECT_DATA"))
            }),
    )
}

/// Bolt 版本列表为四个四字节槽。空槽只能在末尾，允许协商清单与次版本范围。
pub(super) fn bolt(mut data: &[u8]) -> Parse {
    magic(&mut data, &[0x60, 0x60, 0xb0, 0x17])?;
    let mut padding = false;
    for index in 0..4 {
        let slot = take(&mut data, 4)?;
        if slot == [0; 4] {
            check(index != 0)?;
            padding = true;
            continue;
        }
        check(
            !padding
                && (slot == [0, 0, 1, 255]
                    || (slot[0] == 0 && slot[1] <= slot[2] && (1..=6).contains(&slot[3]))),
        )?;
    }
    Ok(())
}

pub(super) fn drda(mut data: &[u8]) -> Parse {
    let length = be16(&mut data)?;
    check((10..=32767).contains(&length))?;
    check(byte(&mut data)? == 0xd0)?;
    let flags = byte(&mut data)?;
    check(flags & 0x8f == 1 && be16(&mut data)? != 0)?;
    let body = take(&mut data, length - 6)?;
    complete(exchange(body))
}

/// EXCSAT 中的参数按自身长度遍历，管理器列表由四字节的标识与级别对构成。
fn exchange(mut data: &[u8]) -> Parse {
    let size = data.len();
    check(be16(&mut data)? == size && be16(&mut data)? == 0x1041)?;
    let mut known = false;
    while !data.is_empty() {
        let length = be16(&mut data)?;
        check(length >= 4)?;
        let code = be16(&mut data)?;
        let value = take(&mut data, length - 4)?;
        match code {
            0x1404 => {
                check(!value.is_empty() && value.len().is_multiple_of(4))?;
                known = true;
            }
            0x115e | 0x116d | 0x115a | 0x1147 => known |= !value.is_empty(),
            _ => {}
        }
    }
    check(known)
}

//! 校验 OSC 消息和有限嵌套的消息束，严格按四字节边界读取。
//!
//! 创建时间：2026-12-30T13:09:34+08:00
//! 版本：0.0.9
//! 作者：xigexb

/// 消息束中的每个元素均须独立定界，限制递归深度以约束栈空间。
pub(super) fn packet(data: &[u8], depth: u8) -> Option<()> {
    if depth > 8 || data.len() < 8 || !data.len().is_multiple_of(4) {
        return None;
    }
    if let Some(mut bundle) = data.strip_prefix(b"#bundle\0") {
        bundle.split_off(..8)?;
        while !bundle.is_empty() {
            let len = size(&mut bundle)?;
            packet(bundle.split_off(..len)?, depth + 1)?;
        }
        return Some(());
    }
    message(data)
}

/// 地址及类型串之后的参数数量、尺寸和填充必须恰好匹配。
fn message(mut data: &[u8]) -> Option<()> {
    let address = string(&mut data)?;
    if !address.starts_with(b"/") || !address.iter().all(u8::is_ascii_graphic) {
        return None;
    }
    let tags = string(&mut data)?.strip_prefix(b",")?;
    let mut arrays = 0u32;
    for tag in tags {
        match tag {
            b'i' | b'f' | b'c' | b'r' | b'm' => {
                data.split_off(..4)?;
            }
            b'h' | b't' | b'd' => {
                data.split_off(..8)?;
            }
            b's' | b'S' => {
                string(&mut data)?;
            }
            b'b' => {
                let len = size(&mut data)?;
                padded(&mut data, len)?;
            }
            b'T' | b'F' | b'N' | b'I' => {}
            b'[' => arrays += 1,
            b']' => arrays = arrays.checked_sub(1)?,
            _ => return None,
        }
    }
    (arrays == 0 && data.is_empty()).then_some(())
}

/// 变长字段的长度须能被当前数据报容纳。
fn size(data: &mut &[u8]) -> Option<usize> {
    let len = u32::from_be_bytes(data.split_off(..4)?.try_into().ok()?) as usize;
    (len <= data.len()).then_some(len)
}

/// 字符串的第一个零字节参与对齐，二进制块仅填充末尾的空位。
fn string<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = data.iter().position(|&byte| byte == 0)?;
    let bytes = &padded(data, len + 1)?[..len];
    std::str::from_utf8(bytes).ok()?;
    Some(bytes)
}

fn padded<'a>(data: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let block = data.split_off(..len.next_multiple_of(4))?;
    block[len..]
        .iter()
        .all(|&byte| byte == 0)
        .then_some(&block[..len])
}

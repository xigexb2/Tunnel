//! 校验 Dubbo 二进制请求、Thrift 严格二进制与紧凑消息头、Hazelcast 客户端认证。
//!
//! 创建时间：2026-12-30T13:09:30+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{
    Decision, MAX_PREFIX, Parse, be16, be32, byte, check, compact, complete, label, magic, take,
    varint,
};

pub(super) fn dubbo(mut data: &[u8]) -> Parse {
    magic(&mut data, &[0xda, 0xbb])?;
    let flags = byte(&mut data)?;
    let codec = flags & 0x1f;
    check(flags & 0x80 != 0 && byte(&mut data)? == 0)?;
    check(matches!(codec, 2..=4 | 6..=12 | 16 | 21..=23 | 25 | 30 | 31))?;
    take(&mut data, 8)?;
    let length = be32(&mut data)?;
    check((1..=MAX_PREFIX - 16).contains(&length))?;
    let body = take(&mut data, length)?;
    let event = flags & 0x20 != 0;
    match codec {
        2 if event => check(body == b"N"),
        2 => complete(hessian_request(body)),
        3 | 4 | 7 => check(body.starts_with(&[0xac, 0xed, 0, 5])),
        _ => check(event || length >= 4),
    }
}

/// Hessian2 调用前四项是框架版本、服务名、服务版本和方法名，均按常用 ASCII 字符串处理。
fn hessian_request(mut data: &[u8]) -> Parse {
    for index in 0..4 {
        let marker = byte(&mut data)?;
        let length = match marker {
            0..=31 => usize::from(marker),
            0x30..=0x33 => (usize::from(marker - 0x30) << 8) + usize::from(byte(&mut data)?),
            b'S' => be16(&mut data)?,
            b'N' if index == 2 => 0,
            _ => return Err(Decision::Reject),
        };
        let text = take(&mut data, length)?;
        check(index == 2 || !text.is_empty())?;
        check(text.iter().all(u8::is_ascii_graphic))?;
        if index == 0 {
            check(text.contains(&b'.') && text.iter().all(|b| b.is_ascii_digit() || *b == b'.'))?;
        }
    }
    check(!data.is_empty())
}

/// 带帧传输检查整帧边界，流式传输检查调用头和第一项字段头。
pub(super) fn thrift(mut data: &[u8]) -> Parse {
    match data.first() {
        None => Err(Decision::NeedMore),
        Some(0x80 | 0x82) => thrift_header(data),
        Some(0) => {
            let length = be32(&mut data)?;
            check((6..=MAX_PREFIX - 4).contains(&length))?;
            let body = take(&mut data, length)?;
            check(body.ends_with(&[0]))?;
            complete(thrift_header(body))
        }
        _ => Err(Decision::Reject),
    }
}

fn thrift_header(mut data: &[u8]) -> Parse {
    let name = match byte(&mut data)? {
        0x80 => {
            magic(&mut data, &[1, 0])?;
            check(matches!(byte(&mut data)?, 1 | 4))?;
            let length = be32(&mut data)?;
            check((1..=1024).contains(&length))?;
            let name = take(&mut data, length)?;
            take(&mut data, 4)?;
            match byte(&mut data)? {
                0 => {}
                2..=4 | 6 | 8 | 10..=15 | 16 => {
                    take(&mut data, 2)?;
                }
                _ => return Err(Decision::Reject),
            }
            name
        }
        0x82 => {
            check(matches!(byte(&mut data)?, 0x21 | 0x81))?;
            check(varint(&mut data)? <= u64::from(u32::MAX))?;
            let name = compact(&mut data)?;
            let field = byte(&mut data)?;
            if field != 0 {
                check((1..=13).contains(&(field & 15)))?;
                if field < 16 {
                    check(varint(&mut data)? <= u64::from(u16::MAX))?;
                }
            }
            name
        }
        _ => return Err(Decision::Reject),
    };
    check(
        (1..=1024).contains(&name.len())
            && name
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b"_:.$".contains(&b)),
    )
}

/// CP2 使用小端帧头，首个请求必须为普通或自定义认证。仅在终帧到达后检查集群名。
pub(super) fn hazelcast(mut data: &[u8]) -> Parse {
    magic(&mut data, b"CP2")?;
    let (flags, first) = frame(&mut data)?;
    check(flags & !0x0100 == 0xc000 && first.len() >= 34)?;
    check(matches!(&first[..4], [0, 1 | 2, 0, 0]))?;
    check(first[12..16] == [255; 4] && first[16] <= 1)?;
    let (flags, cluster) = frame(&mut data)?;
    check(flags == 0 && !cluster.is_empty())?;
    for count in 3..=128 {
        let (flags, _) = frame(&mut data)?;
        if flags & 0x2000 != 0 {
            return check(count >= 7 && label(cluster));
        }
    }
    Err(Decision::Reject)
}

fn frame<'a>(data: &mut &'a [u8]) -> Parse<(u16, &'a [u8])> {
    let header = take(data, 6)?;
    let len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
    check((6..=MAX_PREFIX).contains(&len))?;
    let flags = u16::from_le_bytes([header[4], header[5]]);
    Ok((flags, take(data, len - 6)?))
}

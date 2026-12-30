//! 检查 iSCSI 登录阶段和 NFS 的 ONC RPC 请求，不保留登录值或文件数据。
//!
//! 创建时间：2026-12-30T13:10:15+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, MAX_PREFIX, be32, verdict};

/// RFC 7143 登录请求使用固定 48 字节基本头、登录文本及四字节对齐填充。
pub(super) fn iscsi(data: &[u8]) -> Decision {
    if data[0] != 0x43 {
        return Decision::Reject;
    }
    if data.len() < 48 {
        return Decision::NeedMore;
    }
    let flags = data[1];
    let size = be32(&data[4..]) as usize;
    if flags & 0xc0 == 0xc0
        || flags & 0x38 != 0
        || (flags & 0x80 == 0 && flags & 3 != 0)
        || (flags & 0x80 != 0 && !matches!(flags & 7, 1 | 3 | 7))
        || data[2..5] != [0; 3]
        || size == 0
        || size > MAX_PREFIX - 48
        || data[16..20] == [0xff; 4]
        || data[22..24] != [0; 2]
        || data[32..48] != [0; 16]
    {
        return Decision::Reject;
    }
    let Some(body) = data.get(48..48 + size.next_multiple_of(4)) else {
        return Decision::NeedMore;
    };
    let text = &body[..size];
    if body[size..].iter().any(|&b| b != 0) || (flags & 0x40 == 0 && text.last() != Some(&0)) {
        return Decision::Reject;
    }
    verdict(text.split(|&b| b == 0).any(|field| {
        field.strip_prefix(b"InitiatorName=").is_some_and(|name| {
            name.starts_with(b"iqn.") || name.starts_with(b"eui.") || name.starts_with(b"naa.")
        })
    }))
}

/// RFC 5531 固定调用头 24 字节，凭证与验证器分别至多 400 字节并带八字节头。
const RPC_HEADER_LIMIT: usize = 24 + 2 * (8 + 400);

/// 一个记录可含多个 RPC 分片；先检查分片长度，完整后再拷贝必要的调用头。
pub(super) fn nfs(data: &[u8]) -> Decision {
    let mut cursor = 0;
    for _ in 0..32 {
        let Some(marker) = data.get(cursor..cursor + 4) else {
            return Decision::NeedMore;
        };
        let value = be32(marker);
        let size = (value & 0x7fff_ffff) as usize;
        if size == 0 || size > MAX_PREFIX.saturating_sub(cursor + 4) {
            return Decision::Reject;
        }
        if cursor == 0
            && size >= 16
            && data.len() >= 20
            && (be32(&data[8..]) != 0 || be32(&data[12..]) != 2 || be32(&data[16..]) != 100003)
        {
            return Decision::Reject;
        }
        cursor += 4 + size;
        if cursor > data.len() {
            return Decision::NeedMore;
        }
        if value & 0x8000_0000 != 0 {
            return verdict(call(&data[..cursor]));
        }
    }
    Decision::Reject
}

/// 仅读取已完整记录的程序号、版本、过程号和两个认证容器边界。
fn call(mut record: &[u8]) -> bool {
    let mut header = [0; RPC_HEADER_LIMIT];
    let mut used = 0;
    while !record.is_empty() && used < header.len() {
        let len = (be32(record) & 0x7fff_ffff) as usize;
        let amount = len.min(header.len() - used);
        header[used..used + amount].copy_from_slice(&record[4..4 + amount]);
        used += amount;
        record = &record[4 + len..];
    }
    if used < 40
        || be32(&header[4..]) != 0
        || be32(&header[8..]) != 2
        || be32(&header[12..]) != 100003
    {
        return false;
    }
    let procedure = be32(&header[20..]);
    let valid = match be32(&header[16..]) {
        2 => procedure <= 17,
        3 => procedure <= 21,
        4 => procedure <= 1,
        _ => false,
    };
    let mut auth = &header[24..used];
    valid && opaque_auth(&mut auth) && opaque_auth(&mut auth)
}

/// AUTH_NONE 对应空认证体，其他认证体按 XDR 的四字节边界跳过。
fn opaque_auth(fields: &mut &[u8]) -> bool {
    let Some(head) = fields.split_off(..8) else {
        return false;
    };
    let count = be32(&head[4..]) as usize;
    count <= 400
        && (be32(head) != 0 || count == 0)
        && fields.split_off(..count.next_multiple_of(4)).is_some()
}

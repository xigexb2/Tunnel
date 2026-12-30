//! 校验 DNS 请求的头部、问题、资源记录与压缩名称边界。
//!
//! 创建时间：2026-12-30T13:01:26+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, LIMIT, complete, word};

/// RFC 1035 的 TCP 长度不包含长度字段自身。
pub(super) fn stream(data: &[u8]) -> Decision {
    if data.len() < 2 {
        return Decision::NeedMore;
    }
    let size = usize::from(word(data)) + 2;
    if !(19..=LIMIT).contains(&size) || (data.len() >= 14 && !header("dns", &data[2..])) {
        return Decision::Reject;
    }
    match data.get(2..size) {
        Some(packet) => complete(query("dns", packet)),
        None => Decision::NeedMore,
    }
}

/// 仅接收问题报文，不把响应、状态查询或动态更新视为标准查询。
fn header(name: &str, packet: &[u8]) -> bool {
    let id = word(packet);
    let flags = word(&packet[2..]);
    let questions = word(&packet[4..]);
    let answers = word(&packet[6..]);
    let authority = word(&packet[8..]);
    match name {
        "dns" => flags & !0x0130 == 0 && questions == 1 && answers == 0 && authority == 0,
        // 多播查询允许附带已知答案、探测记录以及后续报文标志。
        "mdns" => id == 0 && flags & !0x0200 == 0 && (1..=64).contains(&questions),
        "llmnr" => flags & !0x0400 == 0 && questions == 1 && answers == 0 && authority == 0,
        _ => false,
    }
}

/// 按各分区声明的数量遍历，拒绝缺失字段、超长记录及多余尾部。
pub(super) fn query(name: &str, packet: &[u8]) -> bool {
    packet.len() >= 17 && header(name, packet) && sections(name, packet).is_some()
}

/// 限制首包的记录总数，EDNS 附加记录只允许出现一次。
fn sections(name: &str, packet: &[u8]) -> Option<()> {
    let mut cursor = 12;
    for _ in 0..word(&packet[4..]) {
        let labels = domain(packet, &mut cursor)?;
        let fields = packet.get(cursor..cursor + 4)?;
        cursor += 4;
        let kind = word(fields);
        let class = word(&fields[2..]);
        if matches!(kind, 0 | 41 | 65535) {
            return None;
        }
        match name {
            "dns" if matches!(class, 1 | 3 | 4 | 255) => {}
            "mdns" if labels > 0 && matches!(class & 0x7fff, 1 | 255) => {}
            "llmnr" if class == 1 && (labels == 1 || (labels > 1 && kind == 12)) => {}
            _ => return None,
        }
    }
    let records = usize::from(word(&packet[6..])) + usize::from(word(&packet[8..]));
    let count = records + usize::from(word(&packet[10..]));
    if count > 256 {
        return None;
    }
    let mut opt = false;
    for index in 0..count {
        let labels = domain(packet, &mut cursor)?;
        let fields = packet.get(cursor..cursor + 10)?;
        let kind = word(fields);
        let len = usize::from(word(&fields[8..]));
        cursor += 10;
        let body = packet.get(cursor..cursor + len)?;
        cursor += len;
        match kind {
            0 | 65535 => return None,
            1 if len != 4 => return None,
            28 if len != 16 => return None,
            41 => {
                if opt || labels != 0 || index < records {
                    return None;
                }
                opt = true;
                let mut options = body;
                while !options.is_empty() {
                    let option = options.split_off(..4)?;
                    options.split_off(..usize::from(word(&option[2..])))?;
                }
            }
            _ => {}
        }
    }
    (cursor == packet.len()).then_some(())
}

/// 压缩指针必须回指已出现的名称。最多追踪 16 次，展开长度包含终止字节。
fn domain(packet: &[u8], cursor: &mut usize) -> Option<usize> {
    let mut position = *cursor;
    let mut limit = packet.len();
    let mut jumps = 0;
    let mut labels = 0;
    let mut length = 1;
    loop {
        let head = *packet.get(position..limit)?.first()?;
        match head {
            0 => {
                if jumps == 0 {
                    *cursor = position + 1;
                }
                return Some(labels);
            }
            1..=63 => {
                let size = 1 + usize::from(head);
                position += size;
                length += size;
                labels += 1;
                if length > 255 {
                    return None;
                }
            }
            192..=255 if jumps < 16 => {
                let pointer = usize::from(word(packet.get(position..position + 2)?) & 0x3fff);
                if pointer < 12 || pointer >= position || position + 2 > limit {
                    return None;
                }
                if jumps == 0 {
                    *cursor = position + 2;
                }
                limit = position;
                position = pointer;
                jumps += 1;
            }
            _ => return None,
        }
    }
}

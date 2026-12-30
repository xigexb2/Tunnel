//! 校验明文对等网络握手。随机化或加密的传输不按明文协议放行。
//!
//! 创建时间：2026-12-30T13:09:42+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::{Decision, MAX_PREFIX, le16, le32, prefix, verdict};
use ring::digest::{SHA256, digest};

/// BEP 3 允许对端先发送保留位及资源摘要，收到响应后再补充节点标识。
pub(super) fn bittorrent(data: &[u8]) -> Decision {
    if !prefix(data, b"\x13BitTorrent protocol") {
        return Decision::Reject;
    }
    if data.len() < 48 {
        return Decision::NeedMore;
    }
    verdict(data[28..48] != [0; 20])
}

/// 比特币第一代消息先发送 version，校验网络魔数、载荷长度及双 SHA-256 校验字段。
pub(super) fn bitcoin(data: &[u8]) -> Decision {
    let networks: [[u8; 4]; 5] = [
        [0xf9, 0xbe, 0xb4, 0xd9],
        [0x0b, 0x11, 0x09, 0x07],
        [0x1c, 0x16, 0x3f, 0x28],
        [0xfa, 0xbf, 0xb5, 0xda],
        [0x0a, 0x03, 0xcf, 0x40],
    ];
    if !networks.iter().any(|magic| prefix(data, magic))
        || (data.len() > 4 && !prefix(&data[4..], b"version\0\0\0\0\0"))
    {
        return Decision::Reject;
    }
    if data.len() < 24 {
        return Decision::NeedMore;
    }
    let size = le32(&data[16..]) as usize;
    if !(85..=344).contains(&size) {
        return Decision::Reject;
    }
    let Some(payload) = data.get(24..24 + size) else {
        return Decision::NeedMore;
    };
    let version = le32(payload);
    if !(209..=0x7fff_ffff).contains(&version) {
        return Decision::Reject;
    }
    // 用户代理以 CompactSize 编码长度，最多允许 256 字节。
    let end = match payload[80] {
        n @ 0..=252 => 81 + usize::from(n),
        253 if (253..=256).contains(&le16(&payload[81..])) => 83 + le16(&payload[81..]),
        _ => return Decision::Reject,
    };
    if size != end + 4 && !(version >= 70001 && size == end + 5 && payload[size - 1] <= 1) {
        return Decision::Reject;
    }
    let checksum = digest(&SHA256, digest(&SHA256, payload).as_ref());
    verdict(checksum.as_ref()[..4] == data[20..24])
}

/// 门罗币 Levin 协议的首次握手命令为 1001，请求使用可移植存储格式封装节点信息。
pub(super) fn monero(data: &[u8]) -> Decision {
    if !prefix(data, &[1, 0x21, 1, 1, 1, 1, 1, 1]) {
        return Decision::Reject;
    }
    if data.len() < 33 {
        return Decision::NeedMore;
    }
    let size = le32(&data[8..]) as usize;
    if le32(&data[12..]) != 0
        || !(36..=MAX_PREFIX - 33).contains(&size)
        || data[16] != 1
        || le32(&data[17..]) != 1001
        || le32(&data[21..]) != 0
        || le32(&data[25..]) != 1
        || le32(&data[29..]) != 1
    {
        return Decision::Reject;
    }
    let Some(payload) = data.get(33..33 + size) else {
        return Decision::NeedMore;
    };
    if !payload.starts_with(&[1, 0x11, 1, 1, 1, 1, 2, 1, 1]) || payload[9] != 8 {
        return Decision::Reject;
    }
    // 两个对象的顺序不固定，只在载荷完整后各扫描一次。
    let node = b"\x09node_data\x0c";
    let info = b"\x0cpayload_data\x0c";
    verdict(
        payload.windows(node.len()).any(|bytes| bytes == node)
            && payload.windows(info.len()).any(|bytes| bytes == info),
    )
}

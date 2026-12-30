//! 识别对等网络、专线接入、存储和设备协议的首个客户端请求。
//!
//! 创建时间：2026-12-30T13:09:11+08:00
//! 版本：0.0.9
//! 作者：xigexb

mod devices;
mod peers;
mod storage;

use super::{Decision, MAX_PREFIX};

/// 在每个长度字段就绪时检查上限，完整首帧之后的粘连数据不参与判定。
pub(super) fn classify(name: &str, data: &[u8], previous: usize) -> Decision {
    if previous > data.len() || data.len() > MAX_PREFIX {
        return Decision::Reject;
    }
    if data.is_empty() {
        return Decision::NeedMore;
    }
    match name {
        "bittorrent" => peers::bittorrent(data),
        "bitcoin" => peers::bitcoin(data),
        "monero" => peers::monero(data),
        "openvpn_tcp" => openvpn(data),
        "pptp" => pptp(data),
        "iscsi" => storage::iscsi(data),
        "nfs" => storage::nfs(data),
        "adb" => adb(data),
        "ethernet_ip" => devices::ethernet_ip(data),
        "fins_tcp" => devices::fins(data),
        "mc_protocol" => devices::mc(data),
        "smpp" => smpp(data),
        _ => Decision::Reject,
    }
}

/// 已取得完整请求时，将协议字段校验转换为最终结论。
fn verdict(valid: bool) -> Decision {
    if valid {
        Decision::Accept
    } else {
        Decision::Reject
    }
}

/// 比较当前已到达的固定标记，短前缀不直接放行。
fn prefix(data: &[u8], marker: &[u8]) -> bool {
    data.starts_with(marker) || marker.starts_with(data)
}

/// 读取调用方已确认存在的四字节网络序字段。
fn be32(data: &[u8]) -> u32 {
    u32::from_be_bytes([data[0], data[1], data[2], data[3]])
}

/// 读取调用方已确认存在的四字节小端字段。
fn le32(data: &[u8]) -> u32 {
    u32::from_le_bytes([data[0], data[1], data[2], data[3]])
}

/// 读取调用方已确认存在的双字节网络序字段。
fn be16(data: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([data[0], data[1]]))
}

/// 读取调用方已确认存在的双字节小端字段。
fn le16(data: &[u8]) -> usize {
    usize::from(u16::from_le_bytes([data[0], data[1]]))
}

/// OpenVPN TCP 首帧须为客户端硬重置。受保护的控制通道仅能检查外层结构。
fn openvpn(data: &[u8]) -> Decision {
    if data.len() < 2 {
        return Decision::NeedMore;
    }
    let size = be16(data);
    if !(14..=2048).contains(&size) || data.get(2).is_some_and(|&b| !matches!(b, 8 | 56 | 80)) {
        return Decision::Reject;
    }
    let Some(frame) = data.get(2..2 + size) else {
        return Decision::NeedMore;
    };
    if frame[1..9] == [0; 8] {
        return Decision::Reject;
    }
    // 初始控制消息的确认数组为空，可靠消息序号为零。
    if size == 14 {
        return verdict(frame[0] != 80 && frame[9..] == [0; 5]);
    }
    if frame[0] == 80 {
        // tls-crypt-v2 在密文后附带封装密钥及包含长度自身的两字节长度。
        let wrapped = be16(&frame[size - 2..]);
        return verdict(
            (290..=1024).contains(&wrapped) && size == 54 + wrapped && be32(&frame[9..]) != 0,
        );
    }
    if size == 54 && frame[0] == 56 && be32(&frame[9..]) != 0 {
        return Decision::Accept;
    }
    // tls-auth 附加认证码及八字节重放保护字段。
    verdict(
        matches!(size, 38 | 42 | 50 | 54 | 70 | 86)
            && be32(&frame[size - 13..]) != 0
            && frame[size - 5..] == [0; 5],
    )
}

/// RFC 2637 控制连接由固定的 156 字节启动请求发起，版本为 1.0。
fn pptp(data: &[u8]) -> Decision {
    if !prefix(
        data,
        &[0, 156, 0, 1, 0x1a, 0x2b, 0x3c, 0x4d, 0, 1, 0, 0, 1, 0, 0, 0],
    ) {
        return Decision::Reject;
    }
    if data.len() < 156 {
        return Decision::NeedMore;
    }
    verdict(be32(&data[16..]) <= 3 && be32(&data[20..]) <= 3)
}

/// 识别 ADB 设备连接消息以及本机服务端的十六进制长度前缀请求。
fn adb(data: &[u8]) -> Decision {
    if prefix(data, b"CNXN") {
        if data.len() < 24 {
            return Decision::NeedMore;
        }
        let version = le32(&data[4..]);
        let len = le32(&data[12..]) as usize;
        if !matches!(version, 0x01000000 | 0x01000001)
            || le32(&data[8..]) == 0
            || !(3..=MAX_PREFIX - 24).contains(&len)
            || le32(&data[20..]) != !le32(data)
        {
            return Decision::Reject;
        }
        let Some(body) = data.get(24..24 + len) else {
            return Decision::NeedMore;
        };
        let checksum = le32(&data[16..]);
        return verdict(
            (body.starts_with(b"host::") || body.starts_with(b"device::"))
                && ((version == 0x01000001 && checksum == 0)
                    || body.iter().map(|&b| u32::from(b)).sum::<u32>() == checksum),
        );
    }
    if !data.iter().take(4).all(u8::is_ascii_hexdigit) {
        return Decision::Reject;
    }
    if data.len() < 4 {
        return Decision::NeedMore;
    }
    let Some(len) = hex(&data[..4]) else {
        return Decision::Reject;
    };
    if !(6..=MAX_PREFIX - 4).contains(&len) {
        return Decision::Reject;
    }
    let Some(cmd) = data.get(4..4 + len) else {
        return Decision::NeedMore;
    };
    verdict(
        [
            b"host:".as_slice(),
            b"host-usb:",
            b"host-local:",
            b"host-serial:",
        ]
        .iter()
        .any(|p| cmd.starts_with(p) && cmd.len() > p.len())
            && cmd.iter().all(|b| b.is_ascii_graphic() || *b == b' '),
    )
}

/// 读取最多四字节的无符号十六进制 ASCII 字段。
fn hex(bytes: &[u8]) -> Option<usize> {
    bytes.iter().try_fold(0, |n, &b| {
        Some(n * 16 + char::from(b).to_digit(16)? as usize)
    })
}

/// SMPP 仅接受接收、发送和双向绑定请求，逐项检查空字符边界但不保留口令。
fn smpp(data: &[u8]) -> Decision {
    if data.len() < 4 {
        return Decision::NeedMore;
    }
    let size = be32(data) as usize;
    if !(23..=98).contains(&size) {
        return Decision::Reject;
    }
    let Some(packet) = data.get(..size) else {
        return Decision::NeedMore;
    };
    if !matches!(be32(&packet[4..]), 1 | 2 | 9)
        || be32(&packet[8..]) != 0
        || !(1..=0x7fff_ffff).contains(&be32(&packet[12..]))
    {
        return Decision::Reject;
    }
    let mut fields = &packet[16..];
    for limit in [16, 9, 13] {
        let Some(end) = fields.iter().take(limit).position(|&b| b == 0) else {
            return Decision::Reject;
        };
        if !fields[..end].is_ascii() {
            return Decision::Reject;
        }
        fields = &fields[end + 1..];
    }
    let Some(meta) = fields.split_off(..3) else {
        return Decision::Reject;
    };
    verdict(
        matches!(meta[0], 0x33 | 0x34 | 0x50)
            && meta[1] <= 6
            && meta[2] <= 18
            && fields.len() <= 41
            && fields
                .strip_suffix(&[0])
                .is_some_and(|s| s.is_ascii() && !s.contains(&0)),
    )
}

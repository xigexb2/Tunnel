//! 校验远程接入、代理、路由及工业协议的首个请求，业务认证仍由目标服务完成。
//!
//! 创建时间：2026-12-30T13:00:34+08:00
//! 版本：0.0.9
//! 作者：xigexb

mod industrial;
mod ldap;
mod windows;

use super::Decision;

/// 所有解析都只借用首帧，上一轮长度用于增量查找行结束符。
pub(super) fn classify(name: &str, data: &[u8], previous: usize) -> Decision {
    if previous > data.len() || data.len() > super::MAX_PREFIX {
        return Decision::Reject;
    }
    if data.is_empty() {
        return Decision::NeedMore;
    }
    match name {
        "ssh" => ssh(data, previous),
        "rdp" | "s7" if data[0] == 3 => windows::connection(data, name == "rdp"),
        "smb" if data[0] == 0 => windows::smb(data),
        "socks4" if data[0] == 4 => socks4(data),
        "socks5" if data[0] == 5 => socks5(data),
        "modbus_tcp" => industrial::modbus(data),
        "iec104" if data[0] == 0x68 => industrial::iec104(data),
        "opcua" if matches!(data[0], b'H' | b'R') => industrial::opcua(data),
        "dnp3" if data[0] == 5 => industrial::dnp3(data),
        "bgp" if data[0] == 0xff => bgp(data),
        "ldap" if data[0] == 0x30 => ldap::classify(data),
        "rtmp" if data[0] == 3 => rtmp(data),
        _ => Decision::Reject,
    }
}

/// 仅在首帧已完整时将字段检查结果转换为最终判定。
fn verdict(valid: bool) -> Decision {
    if valid {
        Decision::Accept
    } else {
        Decision::Reject
    }
}

/// 读取网络序双字节字段，调用处已校验固定头长度。
fn be(bytes: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// 读取小端双字节字段，调用处已校验固定头长度。
fn le(bytes: &[u8]) -> usize {
    usize::from(u16::from_le_bytes([bytes[0], bytes[1]]))
}

/// RFC 4253 的版本标识行含 CRLF 最多 255 字节，必须包含软件版本。
fn ssh(data: &[u8], previous: usize) -> Decision {
    let headers: [&[u8]; 2] = [b"SSH-2.0-", b"SSH-1.99-"];
    let Some(header) = headers
        .iter()
        .find(|h| data.starts_with(h) || h.starts_with(data))
    else {
        return Decision::Reject;
    };
    let limit = data.len().min(255);
    let start = previous.min(limit);
    let Some(offset) = data[start..limit].iter().position(|&b| b == b'\n') else {
        return if limit == 255 {
            Decision::Reject
        } else {
            Decision::NeedMore
        };
    };
    let Some(line) = data[header.len()..start + offset].strip_suffix(b"\r") else {
        return Decision::Reject;
    };
    verdict(
        line.first().is_some_and(u8::is_ascii_graphic)
            && line.iter().all(|b| b.is_ascii_graphic() || *b == b' '),
    )
}

/// SOCKS4 的用户标识以零结束，4a 域名模式另有非空、以零结束的目标名称。
fn socks4(data: &[u8]) -> Decision {
    if data.get(1).is_some_and(|b| !matches!(*b, 1 | 2)) {
        return Decision::Reject;
    }
    if data.len() < 8 {
        return Decision::NeedMore;
    }
    if be(&data[2..]) == 0 || data[4..8] == [0; 4] {
        return Decision::Reject;
    }
    // 限制两个字符串各最多 255 字节，避免等待无终止符的任意长输入。
    let user = &data[8..data.len().min(264)];
    let Some(end) = user.iter().position(|b| *b == 0) else {
        return if user.len() == 256 {
            Decision::Reject
        } else {
            Decision::NeedMore
        };
    };
    if data[4..7] != [0; 3] {
        return Decision::Accept;
    }
    let domain = &data[9 + end..];
    let Some(end) = domain.iter().take(256).position(|b| *b == 0) else {
        return if domain.len() >= 256 {
            Decision::Reject
        } else {
            Decision::NeedMore
        };
    };
    verdict(end > 0 && domain[..end].iter().all(u8::is_ascii_graphic))
}

/// RFC 1928 的方法协商中 0xff 只允许出现在服务器拒绝响应中。
fn socks5(data: &[u8]) -> Decision {
    let Some(&count) = data.get(1) else {
        return Decision::NeedMore;
    };
    let Some(methods) = data.get(2..2 + usize::from(count)) else {
        return Decision::NeedMore;
    };
    verdict(!methods.is_empty() && methods.iter().all(|&m| matches!(m, 0..=9 | 0x80..=0xfe)))
}

/// RTMP 明文握手为版本 3 和 1536 字节 C1，支持简单握手及携带播放器版本的握手。
fn rtmp(data: &[u8]) -> Decision {
    if data.len() < 9 {
        return Decision::NeedMore;
    }
    if data[5..9] != [0; 4] && !(9..=32).contains(&data[5]) {
        return Decision::Reject;
    }
    let Some(random) = data.get(9..1537) else {
        return Decision::NeedMore;
    };
    // 明文 RTMP 缺少独立魔数，排除填充常量的伪随机区。
    verdict(random.iter().any(|&b| b != random[0]))
}

/// 仅接受 BGP-4 OPEN，校验固定标记、保持时间及可选参数边界。
fn bgp(data: &[u8]) -> Decision {
    if data.iter().take(16).any(|b| *b != 0xff) {
        return Decision::Reject;
    }
    if data.len() < 19 {
        return Decision::NeedMore;
    }
    let size = be(&data[16..]);
    if !(29..=4096).contains(&size) || data[18] != 1 {
        return Decision::Reject;
    }
    let Some(packet) = data.get(..size) else {
        return Decision::NeedMore;
    };
    if packet[19] != 4
        || be(&packet[20..]) == 0
        || matches!(be(&packet[22..]), 1 | 2)
        || packet[24..28] == [0; 4]
    {
        return Decision::Reject;
    }
    // RFC 9072 通过首个参数类型 255 宣告两字节扩展长度。
    let extended = packet[28] != 0 && packet.get(29) == Some(&255);
    let mut params = if extended {
        if size < 32 || be(&packet[30..]) != size - 32 {
            return Decision::Reject;
        }
        &packet[32..]
    } else {
        if usize::from(packet[28]) != size - 29 {
            return Decision::Reject;
        }
        &packet[29..]
    };
    while let Some(kind) = params.split_off_first() {
        let Some(length) = params.split_off(..if extended { 2 } else { 1 }) else {
            return Decision::Reject;
        };
        let size = if extended {
            be(length)
        } else {
            usize::from(length[0])
        };
        if *kind == 0 || params.split_off(..size).is_none() {
            return Decision::Reject;
        }
    }
    Decision::Accept
}

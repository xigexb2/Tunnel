//! 校验 MQTT-SN、KNXnet/IP 和 FINS 的常用客户端请求。
//!
//! 创建时间：2026-12-30T13:08:49+08:00
//! 版本：0.0.9
//! 作者：xigexb

use super::word;

/// MQTT-SN 1.2 的设备发现或建连消息，拒绝保留位与不完整的设备标识。
pub(super) fn mqtt_sn(data: &[u8]) -> bool {
    if data.len() < 3 || data.len() != usize::from(data[0]) {
        return false;
    }
    match &data[1..] {
        [0x01, _] => true,
        [0x04, flags, 1, _, _, id @ ..] => {
            flags & !0x0c == 0
                && (1..=23).contains(&id.len())
                && std::str::from_utf8(id).is_ok_and(|s| !s.chars().any(char::is_control))
        }
        _ => false,
    }
}

/// KNXnet/IP 的服务头长度和版本固定。传统 IPv4 UDP 端点也允许 NAT 全零地址。
pub(super) fn knx_ip(data: &[u8]) -> bool {
    if data.len() < 6 || !data.starts_with(&[6, 0x10]) || word(&data[4..]) != data.len() {
        return false;
    }
    let body = &data[6..];
    let endpoint = |addr: &[u8]| addr.len() == 8 && addr.starts_with(&[8, 1]);
    match word(&data[2..]) {
        0x0201 | 0x0203 => endpoint(body),
        0x0205 => {
            body.len() >= 18
                && endpoint(&body[..8])
                && endpoint(&body[8..16])
                && matches!(&body[16..], [2, 3] | [4, 4, 2 | 4 | 0x80, 0])
        }
        0x0207 | 0x0209 => body.len() == 10 && body[1] == 0 && endpoint(&body[2..]),
        0x0530 => routing(body),
        _ => false,
    }
}

/// 路由指示必须包含完整的 cEMI 链路层报文和声明长度的网络层数据。
fn routing(data: &[u8]) -> bool {
    let [0x29, extra, rest @ ..] = data else {
        return false;
    };
    let Some(frame) = rest.get(usize::from(*extra)..) else {
        return false;
    };
    frame.len() >= 8
        && frame[0] & 0x40 == 0
        && frame[1] & 0x0f == 0
        && frame.len() == 8 + usize::from(frame[6])
}

/// FINS/UDP 命令帧使用十字节路由头，拒绝响应帧、保留位与非法节点地址。
pub(super) fn fins_udp(data: &[u8]) -> bool {
    if data.len() < 12
        || !matches!(data[0], 0x80 | 0x81)
        || data[1] != 0
        || data[2] > 7
        || data[3] > 127
        || data[6] > 127
        || data[7] == 255
    {
        return false;
    }
    let command = word(&data[10..]);
    let args = &data[12..];
    match command {
        0x0101 | 0x0102 if args.len() >= 6 => {
            // 读写常用 DM、CIO、WR、HR、AR、EM 区，按位或字校验写入长度。
            let width = match args[0] {
                0x02 | 0x20..=0x2f | 0x30..=0x33 if args[3] <= 15 => 1,
                0x82 | 0xa0..=0xaf | 0xb0..=0xb3 if args[3] == 0 => 2,
                _ => return false,
            };
            let count = word(&args[4..]);
            count > 0
                && count * width <= 2000
                && args.len()
                    == if command == 0x0101 {
                        6
                    } else {
                        6 + count * width
                    }
        }
        0x0501 => matches!(args, [] | [0..=2]),
        0x0601 | 0x0701 => args.is_empty(),
        _ => false,
    }
}

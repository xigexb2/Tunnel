//! 按传输边界识别请求报文，流式入口只消费首个完整头部或消息。
//!
//! 创建时间：2026-12-30T13:00:53+08:00
//! 版本：0.0.9
//! 作者：xigexb

mod dns;
mod signal;
mod stun;
mod syslog;
mod xmpp;

use super::Decision;

/// 识别缓冲区由原生入口持有，所有解析均借用该缓冲区。
const LIMIT: usize = 64 * 1024;

/// 识别 TCP 首个业务请求，previous 表示上次已检查的前缀长度。
pub(super) fn tcp(name: &str, data: &[u8], previous: usize) -> Decision {
    if previous > data.len() || data.len() > LIMIT {
        return Decision::Reject;
    }
    let decision = match name {
        "dns" => dns::stream(data),
        "sip" | "rtsp" => signal::stream(name, data, previous),
        "stun" | "turn" => stun::stream(name, data),
        "syslog" => syslog::stream(data, previous),
        "xmpp" => xmpp::stream(data, previous),
        _ => Decision::Reject,
    };
    match decision {
        Decision::NeedMore if data.len() == LIMIT => Decision::Reject,
        _ => decision,
    }
}

/// UDP 保留单个数据报的边界，长度不足不得跨报文拼接。
pub(super) fn udp(name: &str, data: &[u8]) -> bool {
    match name {
        "dns" | "mdns" | "llmnr" => dns::query(name, data),
        "sip" => signal::datagram(data),
        "syslog" => syslog::message(data),
        "stun" | "turn" => stun::message(name, data),
        _ => false,
    }
}

/// 仅在首个消息边界确定后使用二态判定。
fn complete(valid: bool) -> Decision {
    if valid {
        Decision::Accept
    } else {
        Decision::Reject
    }
}

/// 从完整字段中读取网络字节序的无符号整数。
fn word(data: &[u8]) -> u16 {
    u16::from_be_bytes([data[0], data[1]])
}
